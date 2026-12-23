use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde_json::json;
use tempfile::TempDir;
use walletkit_sqlite::{Connection, StepResult};
use zeroize::Zeroizing;

use crate::config::{self, Settings};
use crate::error::{ReaderError, Result};
use crate::reader::LineRepository;

const OFFICIAL_APP: &str = "/Applications/LINE.app";
const PROCESS_NAME: &str = "LINE";
const CP: &str = "/bin/cp";
const CODESIGN: &str = "/usr/bin/codesign";
const KILL: &str = "/bin/kill";
const LLDB: &str = "/usr/bin/lldb";
const OPEN: &str = "/usr/bin/open";
const PGREP: &str = "/usr/bin/pgrep";
const PLUTIL: &str = "/usr/bin/plutil";
const SECURITY: &str = "/usr/bin/security";
const SHASUM: &str = "/usr/bin/shasum";
const XATTR: &str = "/usr/bin/xattr";
const REQUIRED_TOOLS: &[&str] = &[
    CP, CODESIGN, KILL, LLDB, OPEN, PGREP, PLUTIL, SECURITY, SHASUM, XATTR,
];
const PROCESS_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const LLDB_SCANNER: &str = include_str!("lldb_scan.py");
const DEBUG_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
    <key>com.apple.security.cs.disable-library-validation</key>
    <true/>
</dict>
</plist>
"#;

struct Preflight {
    version: String,
    executable: String,
}

struct VerifiedCandidate {
    key: Zeroizing<String>,
    count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LegacyEntry {
    Directory,
    File(String),
}

#[derive(Debug)]
struct LegacyBaseline {
    root: PathBuf,
    root_existed: bool,
    entries: BTreeMap<PathBuf, LegacyEntry>,
}

#[derive(Default)]
struct Cleanup {
    debug: Option<Child>,
    scanner: Option<Child>,
    reopen_official: bool,
    reopen_blocked: bool,
    #[cfg(test)]
    reopen_hook: Option<fn() -> Result<()>>,
    // Kept alive until after the debug and scanner processes have terminated.
    // Explicitly dropped or kept by clean because process::exit skips destructors.
    workspace: Option<TempDir>,
    preserved_workspace: Option<PathBuf>,
    candidate_file: Option<PathBuf>,
    settings: Option<Settings>,
    app_executable: Option<String>,
    original_fingerprint: Option<BTreeMap<PathBuf, String>>,
    legacy_baseline: Option<LegacyBaseline>,
    preserve_workspace: bool,
    cancelled: bool,
    finished: bool,
}

type SharedCleanup = Arc<Mutex<Cleanup>>;

static ACTIVE_CLEANUP: Mutex<Option<SharedCleanup>> = Mutex::new(None);

fn erase_candidate_file(path: &Path) -> Result<()> {
    let mut errors = Vec::new();
    match fs::OpenOptions::new().write(true).open(path) {
        Ok(file) => {
            if let Err(error) = file.set_len(0) {
                errors.push(format!(
                    "could not truncate plaintext scanner candidates: {error}"
                ));
            }
            if let Err(error) = file.sync_all() {
                errors.push(format!("could not sync erased scanner candidates: {error}"));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => errors.push(format!(
            "could not open plaintext scanner candidates for erasure: {error}"
        )),
    }
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => errors.push(format!(
            "could not delete plaintext scanner candidates: {error}"
        )),
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ReaderError::message(errors.join("; ")))
    }
}

impl Cleanup {
    fn reopen(&self) -> Result<()> {
        #[cfg(test)]
        if let Some(hook) = self.reopen_hook {
            return hook();
        }
        reopen_official()
    }

    fn delete_candidate_file(&mut self, path: &Path) -> Result<()> {
        let result = erase_candidate_file(path);
        if result.is_err() {
            self.reopen_blocked = true;
            self.preserve_workspace = true;
        }
        result
    }

    fn delete_candidates(&mut self) -> Result<()> {
        let Some(path) = self.candidate_file.clone() else {
            return Ok(());
        };
        self.delete_candidate_file(&path)
    }

    fn stop_debug(&mut self, timeout: Duration) -> Result<()> {
        let result = if let Some(child) = self.debug.as_mut() {
            terminate_debug_with_timeout(child, timeout)
        } else {
            Ok(())
        };
        if result.is_ok() {
            self.debug = None;
        } else {
            self.reopen_blocked = true;
            self.preserve_workspace = true;
        }
        result
    }

    fn stop_scanner(&mut self, timeout: Duration) -> Result<()> {
        let result = if let Some(child) = self.scanner.as_mut() {
            terminate_process_group_with_timeout(child, "LLDB scanner", timeout)
        } else {
            Ok(())
        };
        if result.is_ok() {
            self.scanner = None;
        } else {
            self.reopen_blocked = true;
            self.preserve_workspace = true;
        }
        result
    }

    fn verify_after_debug(&self) -> Result<()> {
        let mut errors = Vec::new();
        // Remove only artifacts created by the debug copy before hashing every
        // official database. Pre-existing legacy files must still be unchanged.
        if let Some(baseline) = self.legacy_baseline.as_ref()
            && let Err(error) = restore_legacy_baseline(baseline)
        {
            errors.push(error.to_string());
        }
        if let Some(baseline) = self.original_fingerprint.as_ref() {
            let verification = (|| {
                let settings = self.settings.as_ref().ok_or_else(|| {
                    ReaderError::message("Selected database settings are missing from cleanup")
                })?;
                let executable = self.app_executable.as_deref().ok_or_else(|| {
                    ReaderError::message("Official app executable is missing from cleanup")
                })?;
                let current = original_fingerprint(settings, executable)?;
                if current != *baseline {
                    return Err(ReaderError::message(
                        "Official app Info.plist/executable or an official DB/WAL/SHM changed during debug setup",
                    ));
                }
                Ok(())
            })();
            if let Err(error) = verification {
                errors.push(error.to_string());
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ReaderError::message(errors.join("; ")))
        }
    }

    fn finalize_workspace(&mut self, preserve: bool) {
        if preserve {
            if let Some(workspace) = self.workspace.take() {
                let path = workspace.keep();
                eprintln!(
                    "Setup workspace preserved for diagnosis: {}",
                    path.display()
                );
                self.preserved_workspace = Some(path);
            }
        } else {
            self.workspace.take();
        }
    }

    fn clean_with_timeout(&mut self, timeout: Duration) -> Result<()> {
        let mut errors = Vec::new();
        let mut termination_failed = false;
        // Stop the scanner writer before deleting its output. Then stop LINE.
        if let Err(error) = self.stop_scanner(timeout) {
            termination_failed = true;
            errors.push(error.to_string());
        }
        if let Err(error) = self.stop_debug(timeout) {
            termination_failed = true;
            errors.push(error.to_string());
        }

        if !termination_failed {
            if let Err(error) = self.delete_candidates() {
                errors.push(error.to_string());
            }
            if let Err(error) = self.verify_after_debug() {
                errors.push(error.to_string());
            }
        }
        if !errors.is_empty() {
            self.reopen_blocked = true;
            self.preserve_workspace = true;
        }
        if !termination_failed && !self.reopen_blocked && errors.is_empty() && self.reopen_official
        {
            match self.reopen() {
                Ok(()) => self.reopen_official = false,
                Err(error) => {
                    self.reopen_blocked = true;
                    self.preserve_workspace = true;
                    errors.push(error.to_string());
                }
            }
        }
        if self.debug.is_none() && self.scanner.is_none() {
            let preserve = self.preserve_workspace || self.cancelled || !errors.is_empty();
            self.finalize_workspace(preserve);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ReaderError::message(errors.join("; ")))
        }
    }

    fn clean(&mut self) -> Result<()> {
        self.clean_with_timeout(PROCESS_TIMEOUT)
    }

    fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        let result = self.clean();
        self.finished = result.is_ok();
        result
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        // Destructor retries may terminate and erase, but must never reopen after
        // a prior cleanup failure or while the owner is unwinding an error.
        self.reopen_blocked = true;
        if !self.finished
            && let Err(error) = self.clean()
        {
            eprintln!("Setup cleanup failed during drop: {error}");
        }
        if (self.debug.is_some() || self.scanner.is_some())
            && let Some(workspace) = self.workspace.take()
        {
            eprintln!(
                "Debug or scanner process may still be alive; workspace left in place: {}",
                workspace.path().display()
            );
            std::mem::forget(workspace);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct ActiveCleanupGuard;

impl Drop for ActiveCleanupGuard {
    fn drop(&mut self) {
        lock(&ACTIVE_CLEANUP).take();
    }
}

fn register_cleanup(cleanup: &SharedCleanup) -> Result<ActiveCleanupGuard> {
    let mut active = lock(&ACTIVE_CLEANUP);
    if active.is_some() {
        return Err(ReaderError::message("LINE setup is already running"));
    }
    *active = Some(Arc::clone(cleanup));
    Ok(ActiveCleanupGuard)
}

fn install_cancellation_handler() -> Result<()> {
    static HANDLER: OnceLock<std::result::Result<(), String>> = OnceLock::new();
    let result = HANDLER.get_or_init(|| {
        ctrlc::set_handler(|| {
            let cleanup = lock(&ACTIVE_CLEANUP).clone();
            if let Some(cleanup) = cleanup {
                let mut cleanup = lock(&cleanup);
                cleanup.cancelled = true;
                if let Err(error) = cleanup.finish() {
                    let _ = writeln!(
                        std::io::stderr(),
                        "Setup cancellation cleanup failed: {error}"
                    );
                }
            }
            std::process::exit(130);
        })
        .map_err(|error| error.to_string())
    });
    result.clone().map_err(ReaderError::message)
}

fn tool_available(tool: &str) -> bool {
    fs::metadata(tool)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

fn plist_string(info: &Path, key: &str) -> Result<String> {
    let output = Command::new(PLUTIL)
        .args(["-extract", key, "raw", "-o", "-"])
        .arg(info)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(ReaderError::message(format!(
            "Could not read LINE bundle property {key}"
        )));
    }
    let value = std::str::from_utf8(&output.stdout)?.trim();
    if value.is_empty() || value.bytes().any(|byte| matches!(byte, b'\n' | b'\r')) {
        return Err(ReaderError::message(format!(
            "LINE bundle property {key} is invalid"
        )));
    }
    Ok(value.to_owned())
}

fn preflight(settings: &Settings) -> Result<Preflight> {
    if std::env::consts::OS != "macos" {
        return Err(ReaderError::message(
            "LINE setup is only supported on macOS",
        ));
    }
    for tool in REQUIRED_TOOLS {
        if !tool_available(tool) {
            return Err(ReaderError::message(format!(
                "Required macOS tool is unavailable: {tool}"
            )));
        }
    }

    let app = Path::new(OFFICIAL_APP);
    let info = app.join("Contents/Info.plist");
    if !app.is_dir() || !info.is_file() {
        return Err(ReaderError::actionable(
            "Official LINE Desktop was not found at /Applications/LINE.app",
            "Install and open the official LINE Desktop app first",
        ));
    }
    if !settings.database_path.is_file() {
        return Err(ReaderError::actionable(
            "The selected LINE database is unavailable",
            "Open LINE Desktop once, or set LINE_DB_PATH explicitly",
        ));
    }

    let version = plist_string(&info, "CFBundleShortVersionString")?;
    let executable = plist_string(&info, "CFBundleExecutable")?;
    if executable.contains('/')
        || executable.contains('\0')
        || matches!(executable.as_str(), "." | "..")
        || !app.join("Contents/MacOS").join(&executable).is_file()
    {
        return Err(ReaderError::message(
            "The official LINE bundle executable is unavailable",
        ));
    }
    Ok(Preflight {
        version,
        executable,
    })
}

fn expect_status(command: &mut Command, message: &'static str) -> Result<()> {
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(ReaderError::message(message))
    }
}

fn require_terminal(terminal: &impl IsTerminal, name: &str) -> Result<()> {
    if terminal.is_terminal() {
        Ok(())
    } else {
        Err(ReaderError::message(format!(
            "Setup requires an interactive terminal on {name}; piped input is not accepted"
        )))
    }
}

struct SetupTerminal {
    input: BufReader<fs::File>,
    output: fs::File,
}

impl SetupTerminal {
    fn open() -> Result<Self> {
        require_terminal(&std::io::stdin(), "standard input")?;
        let tty = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| {
                ReaderError::message("Setup requires /dev/tty for risk and QR-login confirmation")
            })?;
        require_terminal(&tty, "/dev/tty")?;
        let input = tty.try_clone()?;
        Ok(Self {
            input: BufReader::new(input),
            output: tty,
        })
    }

    fn confirm_setup(&mut self, assume_yes: bool) -> Result<()> {
        confirm_setup_with_io(assume_yes, &mut self.input, &mut self.output)
    }

    fn wait_for_qr_login(&mut self) -> Result<()> {
        wait_for_qr_login_with_io(&mut self.input, &mut self.output)
    }
}

fn confirm_setup_with_io(
    assume_yes: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<()> {
    if assume_yes {
        return Ok(());
    }
    write!(
        output,
        "Type 'yes' to quit LINE and create a temporary debug copy: "
    )?;
    output.flush()?;
    let mut answer = String::new();
    if input.read_line(&mut answer)? == 0 {
        return Err(ReaderError::message("Setup confirmation was not provided"));
    }
    if answer.trim() != "yes" {
        return Err(ReaderError::message("Setup cancelled"));
    }
    Ok(())
}

fn wait_for_qr_login_with_io(input: &mut dyn BufRead, output: &mut dyn Write) -> Result<()> {
    writeln!(
        output,
        "QR-login in the temporary LINE copy. Its HOME and TMPDIR are isolated."
    )?;
    write!(output, "Press Enter only after the chat list appears: ")?;
    output.flush()?;
    let mut answer = String::new();
    if input.read_line(&mut answer)? == 0 {
        return Err(ReaderError::message(
            "QR-login confirmation was not provided",
        ));
    }
    if !answer.trim().is_empty() {
        return Err(ReaderError::message(
            "Press Enter without other input after the chat list appears",
        ));
    }
    Ok(())
}

fn private_directory(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    Ok(())
}

fn create_workspace(cleanup: &SharedCleanup) -> Result<PathBuf> {
    let directory = tempfile::tempdir()?;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
    let path = directory.path().to_path_buf();
    let mut state = lock(cleanup);
    state.candidate_file = Some(path.join("candidates.txt"));
    state.workspace = Some(directory);
    Ok(path)
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(suffix);
    PathBuf::from(value)
}

fn apfs_clone(source: &Path, destination: &Path) -> Result<()> {
    expect_status(
        Command::new(CP).arg("-c").arg(source).arg(destination),
        "Could not APFS-clone the LINE database into the acquisition directory",
    )?;
    fs::set_permissions(destination, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn acquire_database(settings: &Settings, root: &Path) -> Result<PathBuf> {
    let directory = root.join("acquisition");
    private_directory(&directory)?;
    let file_name = settings
        .database_path
        .file_name()
        .ok_or_else(|| ReaderError::message("The selected LINE database has no file name"))?;
    let target = directory.join(file_name);
    apfs_clone(&settings.database_path, &target)?;

    for suffix in ["-wal", "-shm"] {
        let source = sidecar(&settings.database_path, suffix);
        match fs::metadata(&source) {
            Ok(metadata) if metadata.is_file() => {
                apfs_clone(&source, &sidecar(&target, suffix))?;
            }
            Ok(_) => {
                return Err(ReaderError::message(
                    "A LINE database sidecar is not a regular file",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(target)
}

fn official_main_pid() -> Result<Option<u32>> {
    let output = Command::new(PGREP)
        .arg("-x")
        .arg(PROCESS_NAME)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let stdout = std::str::from_utf8(&output.stdout)?;
    let pids: Vec<_> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if pids.len() > 1 {
        return Err(ReaderError::message(
            "Multiple official LINE main processes were found; close extras before setup",
        ));
    }
    match pids.first() {
        Some(pid) => Ok(Some(pid.trim().parse::<u32>().map_err(|_| {
            ReaderError::message("Could not parse the official LINE process ID")
        })?)),
        None => Ok(None),
    }
}

fn quit_official() -> Result<()> {
    if let Some(pid) = official_main_pid()? {
        expect_status(
            Command::new(KILL).arg("-TERM").arg(pid.to_string()),
            "Could not gracefully quit official LINE; quit it manually and retry",
        )?;
    }
    let deadline = Instant::now() + PROCESS_TIMEOUT;
    while official_main_pid()?.is_some() {
        if Instant::now() >= deadline {
            return Err(ReaderError::message(
                "Official LINE did not quit in time; it was not force-killed",
            ));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    Ok(())
}

fn prepare_debug_app(root: &Path) -> Result<PathBuf> {
    let app = root.join("LINE-debug.app");
    expect_status(
        Command::new(CP)
            .arg("-R")
            .arg("-p")
            .arg(OFFICIAL_APP)
            .arg(&app),
        "Could not copy LINE into the private temporary directory",
    )?;

    let receipt = app.join("Contents/_MASReceipt");
    if receipt.exists() {
        fs::rename(receipt, root.join("preserved_MASReceipt"))?;
    }
    expect_status(
        Command::new(XATTR).arg("-cr").arg(&app),
        "Could not clear extended attributes on the temporary LINE copy",
    )?;

    let entitlements = root.join("debug-entitlements.plist");
    write_private_file(&entitlements, DEBUG_ENTITLEMENTS.as_bytes())?;
    expect_status(
        Command::new(CODESIGN)
            .args(["--force", "--deep", "--sign", "-", "--entitlements"])
            .arg(&entitlements)
            .arg(&app),
        "Could not ad-hoc sign the temporary LINE copy",
    )?;
    expect_status(
        Command::new(CODESIGN)
            .args(["--verify", "--deep", "--strict"])
            .arg(&app),
        "The temporary LINE copy failed signature verification",
    )?;
    Ok(app)
}

fn sha256_file(path: &Path) -> Result<String> {
    let output = Command::new(SHASUM)
        .args(["-a", "256"])
        .arg(path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(ReaderError::message(format!(
            "Could not hash {} for setup integrity verification",
            path.display()
        )));
    }
    let text = std::str::from_utf8(&output.stdout)?;
    text.split_whitespace()
        .next()
        .map(str::to_owned)
        .ok_or_else(|| ReaderError::message("Empty SHA-256 result"))
}

fn database_roots() -> Result<[PathBuf; 2]> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| ReaderError::message("HOME is unavailable"))?;
    Ok([
        home.join(config::DEFAULT_DB_DIRECTORIES[0]),
        home.join(config::DEFAULT_DB_DIRECTORIES[1]),
    ])
}

fn legacy_db_root() -> Result<PathBuf> {
    Ok(database_roots()?[1].clone())
}

fn is_legacy_database(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("qw") && name.ends_with(".edb"))
}

fn scan_legacy_directory(
    root: &Path,
    directory: &Path,
    refuse_databases: bool,
    entries: &mut BTreeMap<PathBuf, LegacyEntry>,
) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let relative = path
            .strip_prefix(root)
            .map_err(|_| ReaderError::message("Legacy audit escaped its root"))?
            .to_path_buf();
        if refuse_databases && is_legacy_database(&path) {
            return Err(ReaderError::actionable(
                format!(
                    "A pre-existing legacy LINE database was found at {}",
                    path.display()
                ),
                "Migrate or remove the legacy account through LINE manually, then retry; setup will not modify it",
            ));
        }
        let metadata = fs::symlink_metadata(&path)?;
        let file_type = metadata.file_type();
        if file_type.is_dir() {
            entries.insert(relative, LegacyEntry::Directory);
            scan_legacy_directory(root, &path, refuse_databases, entries)?;
        } else if file_type.is_file() {
            entries.insert(relative, LegacyEntry::File(sha256_file(&path)?));
        } else {
            return Err(ReaderError::message(format!(
                "Legacy LINE directory contains a symlink or unsupported filesystem entry: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn capture_legacy_baseline_with_policy(
    root: &Path,
    refuse_databases: bool,
) -> Result<LegacyBaseline> {
    let root_existed = match fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_dir() => true,
        Ok(_) => {
            return Err(ReaderError::message(
                "Legacy LINE database root is not a real directory",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let mut baseline = LegacyBaseline {
        root: root.to_path_buf(),
        root_existed,
        entries: BTreeMap::new(),
    };
    if root_existed {
        scan_legacy_directory(root, root, refuse_databases, &mut baseline.entries)?;
    }
    Ok(baseline)
}

fn capture_legacy_baseline(root: &Path) -> Result<LegacyBaseline> {
    capture_legacy_baseline_with_policy(root, true)
}

fn restore_legacy_baseline(baseline: &LegacyBaseline) -> Result<()> {
    let current = capture_legacy_baseline_with_policy(&baseline.root, false)?;
    if baseline.root_existed && !current.root_existed {
        return Err(ReaderError::message(
            "The pre-existing legacy LINE directory was removed during debug setup",
        ));
    }
    for (path, expected) in &baseline.entries {
        if current.entries.get(path) != Some(expected) {
            return Err(ReaderError::message(format!(
                "A pre-existing legacy LINE file changed during debug setup: {}",
                baseline.root.join(path).display()
            )));
        }
    }

    let mut created_files = Vec::new();
    let mut created_directories = Vec::new();
    for (path, entry) in current.entries {
        if baseline.entries.contains_key(&path) {
            continue;
        }
        match entry {
            LegacyEntry::Directory => created_directories.push(path),
            LegacyEntry::File(_) => created_files.push(path),
        }
    }
    for path in created_files {
        fs::remove_file(baseline.root.join(path)).map_err(|error| {
            ReaderError::message(format!(
                "Could not remove a debug-created legacy file: {error}"
            ))
        })?;
    }
    created_directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for path in created_directories {
        fs::remove_dir(baseline.root.join(path)).map_err(|error| {
            ReaderError::message(format!(
                "Could not remove a debug-created legacy directory: {error}"
            ))
        })?;
    }
    if !baseline.root_existed && current.root_existed {
        match fs::remove_dir(&baseline.root) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ReaderError::message(format!(
                    "Could not remove the debug-created legacy database root: {error}"
                )));
            }
        }
    }
    Ok(())
}

fn database_fingerprint(
    settings: &Settings,
    roots: &[PathBuf],
) -> Result<BTreeMap<PathBuf, String>> {
    let mut databases = BTreeSet::from([settings.database_path.clone()]);
    for root in roots {
        match fs::symlink_metadata(root) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => {
                return Err(ReaderError::message(format!(
                    "LINE database root is not a real directory: {}",
                    root.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        }
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            if !is_legacy_database(&path) {
                continue;
            }
            let file_type = entry.file_type()?;
            if !file_type.is_file() || file_type.is_symlink() {
                return Err(ReaderError::message(format!(
                    "LINE database is not a regular file: {}",
                    path.display()
                )));
            }
            databases.insert(path);
        }
    }

    let mut paths = BTreeSet::new();
    for database in databases {
        paths.insert(database.clone());
        for suffix in ["-wal", "-shm"] {
            let sidecar = sidecar(&database, suffix);
            match fs::symlink_metadata(&sidecar) {
                Ok(metadata) if metadata.file_type().is_file() => {
                    paths.insert(sidecar);
                }
                Ok(_) => {
                    return Err(ReaderError::message(format!(
                        "LINE database sidecar is not a regular file: {}",
                        sidecar.display()
                    )));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    let mut fingerprint = BTreeMap::new();
    for path in paths {
        let hash = sha256_file(&path)?;
        fingerprint.insert(path, hash);
    }
    Ok(fingerprint)
}

fn original_fingerprint(
    settings: &Settings,
    app_executable: &str,
) -> Result<BTreeMap<PathBuf, String>> {
    let mut fingerprint = database_fingerprint(settings, &database_roots()?)?;
    for path in [
        Path::new(OFFICIAL_APP).join("Contents/Info.plist"),
        Path::new(OFFICIAL_APP)
            .join("Contents/MacOS")
            .join(app_executable),
    ] {
        let hash = sha256_file(&path)?;
        fingerprint.insert(path, hash);
    }
    Ok(fingerprint)
}

fn launch_debug(root: &Path, app: &Path, executable: &str) -> Result<Child> {
    let home = root.join("home");
    let temporary = root.join("tmp");
    private_directory(&home)?;
    private_directory(&temporary)?;
    let mut command = Command::new(app.join("Contents/MacOS").join(executable));
    command
        .current_dir(&home)
        .env("HOME", &home)
        .env("TMPDIR", &temporary)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command.process_group(0);
    command
        .spawn()
        .map_err(|_| ReaderError::message("Could not launch the temporary LINE copy"))
}

fn lldb_import_command(script: &Path) -> Result<String> {
    let path = script
        .to_str()
        .ok_or_else(|| ReaderError::message("The LLDB scanner path is not UTF-8"))?;
    Ok(format!(
        "command script import \"{}\"",
        path.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn ensure_private_candidate_file(path: &Path) -> Result<()> {
    let metadata = fs::metadata(path)
        .map_err(|_| ReaderError::message("LLDB did not produce a candidate file"))?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(ReaderError::message(
            "The LLDB candidate file is not private",
        ));
    }
    Ok(())
}

fn scan_debug(root: &Path, pid: u32, cleanup: &SharedCleanup) -> Result<PathBuf> {
    let script = root.join("lldb_scan.py");
    write_private_file(&script, LLDB_SCANNER.as_bytes())?;
    let mut command = Command::new(LLDB);
    command
        .args(["--batch", "--no-lldbinit", "-o"])
        .arg(format!("process attach --pid {pid}"))
        .arg("-o")
        .arg(lldb_import_command(&script)?)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command.process_group(0);
    {
        // Spawn and registration are atomic relative to cancellation. The wait
        // loop releases the lock so the handler can terminate this writer.
        let mut state = lock(cleanup);
        if state.cancelled {
            return Err(ReaderError::message("Setup cancelled"));
        }
        let child = command
            .spawn()
            .map_err(|_| ReaderError::message("Could not launch LLDB memory scanning"))?;
        state.scanner = Some(child);
    }
    let status = loop {
        let status = {
            let mut state = lock(cleanup);
            state
                .scanner
                .as_mut()
                .ok_or_else(|| ReaderError::message("The LLDB scanner is not running"))?
                .try_wait()?
        };
        if let Some(status) = status {
            break status;
        }
        std::thread::sleep(POLL_INTERVAL);
    };
    // An exited LLDB main process can still leave helpers in its process group.
    // Keep it registered until both the main child and the group are reaped.
    lock(cleanup).stop_scanner(PROCESS_TIMEOUT)?;
    if !status.success() {
        return Err(ReaderError::message(
            "LLDB memory scanning failed; check macOS debugger permissions",
        ));
    }
    let candidates = root.join("candidates.txt");
    ensure_private_candidate_file(&candidates)?;
    Ok(candidates)
}

fn parse_candidate(value: &str) -> Result<Zeroizing<String>> {
    let candidate = Zeroizing::new(value.trim().to_owned());
    if candidate.len() != 32 || config::validate_key(candidate.as_str()).is_err() {
        return Err(ReaderError::message(
            "The scanner produced an invalid key candidate",
        ));
    }
    Ok(candidate)
}

fn candidate_decrypts(database_path: &Path, key: &Zeroizing<String>) -> bool {
    // Keep this check next to SQL construction: only 32 hexadecimal characters
    // can ever be interpolated into the key PRAGMA.
    if key.len() != 32 || config::validate_key(key.as_str()).is_err() {
        return false;
    }
    let Ok(connection) = Connection::open(database_path, true) else {
        return false;
    };
    let pragma = Zeroizing::new(format!(
        "PRAGMA cipher='aes128cbc';\nPRAGMA kdf_iter=1;\nPRAGMA key='{}';",
        key.as_str()
    ));
    if connection.execute_batch_zeroized(&pragma).is_err()
        || connection.execute_batch("PRAGMA query_only=1").is_err()
    {
        return false;
    }
    let Ok(mut statement) = connection.prepare("SELECT count(*) FROM sqlite_schema") else {
        return false;
    };
    match statement.step() {
        Ok(StepResult::Row(row)) => row.column_i64(0) >= 0,
        _ => false,
    }
}

fn valid_candidates(
    candidate_file: &Path,
    database_path: &Path,
    cleanup: &SharedCleanup,
) -> Result<Vec<Zeroizing<String>>> {
    let contents = Zeroizing::new(
        fs::read_to_string(candidate_file)
            .map_err(|_| ReaderError::message("Could not read the scanner candidate file"))?,
    );
    lock(cleanup).delete_candidate_file(candidate_file)?;
    let mut unique: Vec<Zeroizing<String>> = Vec::new();
    for line in contents.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let candidate = parse_candidate(line)?;
        if !unique
            .iter()
            .any(|existing| existing.as_str() == candidate.as_str())
        {
            unique.push(candidate);
        }
    }
    eprintln!("Validating {} unique memory candidates", unique.len());
    Ok(unique
        .into_iter()
        .filter(|candidate| candidate_decrypts(database_path, candidate))
        .collect())
}

fn debug_group_signal_command(pgid: u32, signal: &str) -> Command {
    let mut command = Command::new(KILL);
    command.arg(signal).arg("--").arg(format!("-{pgid}"));
    command
}

fn signal_debug_group(pgid: u32, signal: &str) -> Result<bool> {
    let status = debug_group_signal_command(pgid, signal)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(status.success())
}

fn debug_group_exists(pgid: u32) -> Result<bool> {
    let status = Command::new(PGREP)
        .arg("-g")
        .arg(pgid.to_string())
        .arg(".")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(ReaderError::message(
            "Could not inspect a temporary process group",
        )),
    }
}

fn terminate_process_group_with_timeout(
    child: &mut Child,
    description: &str,
    timeout: Duration,
) -> Result<()> {
    let pgid = child.id();
    if debug_group_exists(pgid)? && !signal_debug_group(pgid, "-TERM")? && debug_group_exists(pgid)?
    {
        return Err(ReaderError::message(format!(
            "Could not send TERM to the {description} process group"
        )));
    }

    let deadline = Instant::now() + timeout;
    loop {
        // Success requires both a reaped main child and an empty dedicated
        // process group. An empty original PGID alone is not sufficient.
        let main_exited = child.try_wait()?.is_some();
        let group_exists = debug_group_exists(pgid)?;
        if main_exited && !group_exists {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let message = if !main_exited && !group_exists {
                format!(
                    "The {description} main process is still running outside its original process group"
                )
            } else {
                format!("The {description} process group did not exit and reap after TERM")
            };
            return Err(ReaderError::message(message));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn terminate_debug_with_timeout(child: &mut Child, timeout: Duration) -> Result<()> {
    terminate_process_group_with_timeout(child, "temporary LINE", timeout)
}

#[cfg(test)]
fn terminate_debug(child: &mut Child) -> Result<()> {
    terminate_debug_with_timeout(child, PROCESS_TIMEOUT)
}

fn reopen_command() -> Command {
    let mut command = Command::new(OPEN);
    command.arg(OFFICIAL_APP);
    command
}

fn reopen_official() -> Result<()> {
    expect_status(
        &mut reopen_command(),
        "Could not reopen the official LINE app",
    )
}

fn ensure_not_cancelled(cleanup: &SharedCleanup) -> Result<()> {
    if lock(cleanup).cancelled {
        Err(ReaderError::message("Setup cancelled"))
    } else {
        Ok(())
    }
}

fn run_inner(
    settings: &Settings,
    assume_yes: bool,
    cleanup: &SharedCleanup,
) -> Result<VerifiedCandidate> {
    // Open and validate the real terminal before preflight invokes any helper.
    // This is required even with --yes: piped stdin can never satisfy QR login.
    let mut terminal = SetupTerminal::open()?;
    let preflight = preflight(settings)?;
    eprintln!("Official LINE version: {}", preflight.version);
    eprintln!(
        "Setup may log out the current desktop session. The official app and database are never modified."
    );
    terminal.confirm_setup(assume_yes)?;

    // Refuse legacy databases before quitting anything. The baseline used for
    // post-debug verification is captured again after official LINE exits.
    let legacy_root = legacy_db_root()?;
    capture_legacy_baseline(&legacy_root)?;

    let root = create_workspace(cleanup)?;
    // Set this before any quit request so every subsequent error path reopens
    // (or simply activates) the official app without forcing a second instance.
    lock(cleanup).reopen_official = true;
    quit_official()?;
    let legacy_baseline = capture_legacy_baseline(&legacy_root)?;
    {
        let mut state = lock(cleanup);
        state.settings = Some(settings.clone());
        state.legacy_baseline = Some(legacy_baseline);
    }
    let acquisition = acquire_database(settings, &root)?;
    let debug_app = prepare_debug_app(&root)?;
    let original_fingerprint = original_fingerprint(settings, &preflight.executable)?;
    {
        let mut state = lock(cleanup);
        state.app_executable = Some(preflight.executable.clone());
        state.original_fingerprint = Some(original_fingerprint);
    }

    ensure_not_cancelled(cleanup)?;
    {
        // Launch and registration are atomic relative to the Ctrl-C handler, so
        // cancellation can never miss a newly spawned debug process.
        let mut state = lock(cleanup);
        if state.cancelled {
            return Err(ReaderError::message("Setup cancelled"));
        }
        let child = launch_debug(&root, &debug_app, &preflight.executable)?;
        state.debug = Some(child);
    }

    // This manual /dev/tty confirmation is required even with assume_yes.
    terminal.wait_for_qr_login()?;
    ensure_not_cancelled(cleanup)?;
    let pid = lock(cleanup)
        .debug
        .as_ref()
        .ok_or_else(|| ReaderError::message("The temporary LINE copy is not running"))?
        .id();
    let candidate_file = scan_debug(&root, pid, cleanup)?;
    // LLDB has detached and exited. Reap the debug process group before opening
    // the acquisition snapshot, so no debug-side writes race key verification.
    lock(cleanup).stop_debug(PROCESS_TIMEOUT)?;
    let mut candidates = valid_candidates(&candidate_file, &acquisition, cleanup)?;
    let candidate_count = candidates.len();
    if candidates.is_empty() {
        return Err(ReaderError::actionable(
            "No valid LINE database key candidate was found",
            "Retry after the temporary LINE copy has finished loading chats",
        ));
    }
    if candidates.len() != 1 {
        return Err(ReaderError::message(
            "Multiple valid LINE database keys were found; refusing to choose one",
        ));
    }
    let candidate = candidates.pop().expect("one valid candidate");

    let mut acquisition_settings = settings.clone();
    acquisition_settings.database_path = acquisition;
    LineRepository::verify_key(&acquisition_settings, candidate.as_str())?;
    Ok(VerifiedCandidate {
        key: candidate,
        count: candidate_count,
    })
}

pub fn run(settings: &Settings, assume_yes: bool) -> Result<serde_json::Value> {
    install_cancellation_handler()?;
    let cleanup = Arc::new(Mutex::new(Cleanup::default()));
    let _active = register_cleanup(&cleanup)?;
    let result = run_inner(settings, assume_yes, &cleanup);
    lock(&cleanup).preserve_workspace |= result.is_err();
    let cleanup_result = lock(&cleanup).finish();
    let verified = match (result, cleanup_result) {
        (Ok(verified), Ok(())) => verified,
        (Err(error), Ok(())) => return Err(error),
        (Ok(_), Err(error)) => return Err(error),
        (Err(error), Err(cleanup_error)) => {
            return Err(ReaderError::message(format!(
                "{error}; cleanup also failed: {cleanup_error}"
            )));
        }
    };

    // Keychain is changed only after the complete process cleanup succeeded.
    // A repeated finish by Drop or the cancellation handler is a no-op.
    ensure_not_cancelled(&cleanup)?;
    config::store_key(settings, verified.key.as_str())?;
    Ok(json!({
        "ok": true,
        "verified": true,
        "stored": true,
        "service": settings.keychain_service.clone(),
        "candidates": verified.count,
        "next": "line-reader doctor",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: &str = "0123456789abcdef0123456789abcdef";
    const WRONG_KEY: &str = "fedcba9876543210fedcba9876543210";

    fn test_settings(database_path: PathBuf) -> Settings {
        Settings {
            database_path,
            keychain_service: "synthetic-line-reader".to_owned(),
            key_file: None,
        }
    }

    #[test]
    fn setup_tools_use_absolute_system_paths() {
        for tool in REQUIRED_TOOLS {
            assert!(Path::new(tool).is_absolute(), "not absolute: {tool}");
            assert_eq!(Command::new(*tool).get_program(), *tool);
        }
        let reopen = reopen_command();
        assert_eq!(reopen.get_program(), OPEN);
        assert!(!reopen.get_args().any(|argument| argument == "-n"));
        let terminate = debug_group_signal_command(42, "-TERM");
        assert_eq!(terminate.get_program(), KILL);
        let arguments: Vec<_> = terminate.get_args().collect();
        assert_eq!(arguments, &["-TERM", "--", "-42"]);
    }

    #[test]
    fn confirmations_reject_invalid_input_and_non_terminals() {
        let null = fs::File::open("/dev/null").expect("open synthetic non-terminal");
        assert!(require_terminal(&null, "synthetic pipe").is_err());

        let mut input = std::io::Cursor::new("no\n");
        let mut output = Vec::new();
        assert!(confirm_setup_with_io(false, &mut input, &mut output).is_err());
        let mut input = std::io::Cursor::new("yes\n");
        assert!(confirm_setup_with_io(false, &mut input, &mut output).is_ok());

        let mut input = std::io::Cursor::new("not-empty\n");
        assert!(wait_for_qr_login_with_io(&mut input, &mut output).is_err());
        let mut input = std::io::Cursor::new("\n");
        assert!(wait_for_qr_login_with_io(&mut input, &mut output).is_ok());
    }

    #[test]
    fn cleanup_finish_is_idempotent() {
        let mut cleanup = Cleanup::default();
        let directory = tempfile::tempdir().expect("synthetic cleanup workspace");
        let workspace = directory.path().to_path_buf();
        cleanup.workspace = Some(directory);
        cleanup.finish().expect("empty cleanup succeeds");
        assert!(!workspace.exists());
        cleanup.finish().expect("repeated finish is a no-op");
        assert!(cleanup.finished);
    }

    #[test]
    fn legacy_database_is_refused_without_modifying_it() {
        let directory = tempfile::tempdir().expect("synthetic legacy parent");
        let root = directory.path().join("db");
        private_directory(&root).expect("legacy root");
        let database = root.join("qwexisting.edb");
        write_private_file(&database, b"original").expect("legacy database fixture");
        assert!(capture_legacy_baseline(&root).is_err());
        assert_eq!(
            fs::read(&database).expect("read unchanged legacy DB"),
            b"original"
        );
    }

    #[test]
    fn legacy_restore_preserves_existing_files_and_removes_only_created_artifacts() {
        let directory = tempfile::tempdir().expect("synthetic legacy parent");
        let root = directory.path().join("db");
        private_directory(&root).expect("legacy root");
        let preserved = root.join("notes.txt");
        write_private_file(&preserved, b"preserve me").expect("existing non-DB file");
        let baseline = capture_legacy_baseline(&root).expect("legacy baseline");

        write_private_file(&root.join("qwdebug.edb"), b"debug").expect("debug-created DB");
        let created_directory = root.join("debug-directory");
        private_directory(&created_directory).expect("debug-created directory");
        write_private_file(&created_directory.join("artifact"), b"debug")
            .expect("debug-created nested file");
        restore_legacy_baseline(&baseline).expect("restore legacy baseline");

        assert_eq!(
            fs::read(&preserved).expect("read preserved file"),
            b"preserve me"
        );
        assert!(root.is_dir());
        assert!(!root.join("qwdebug.edb").exists());
        assert!(!created_directory.exists());
    }

    #[test]
    fn legacy_restore_removes_a_root_created_by_debug() {
        let directory = tempfile::tempdir().expect("synthetic legacy parent");
        let root = directory.path().join("db");
        let baseline = capture_legacy_baseline(&root).expect("empty legacy baseline");
        private_directory(&root).expect("debug-created legacy root");
        write_private_file(&root.join("artifact"), b"debug").expect("debug-created artifact");
        restore_legacy_baseline(&baseline).expect("remove debug-created root");
        assert!(!root.exists());
    }

    #[test]
    fn legacy_integrity_failure_blocks_reopen_on_error_cleanup() {
        let directory = tempfile::tempdir().expect("synthetic legacy parent");
        let root = directory.path().join("db");
        private_directory(&root).expect("legacy root");
        let preserved = root.join("notes.txt");
        write_private_file(&preserved, b"original").expect("existing non-DB file");
        let baseline = capture_legacy_baseline(&root).expect("legacy baseline");
        fs::write(&preserved, b"changed").expect("simulate unexpected legacy modification");

        let workspace = tempfile::tempdir().expect("synthetic integrity workspace");
        let workspace_path = workspace.path().to_path_buf();
        let mut cleanup = Cleanup::default();
        cleanup.legacy_baseline = Some(baseline);
        cleanup.reopen_official = true;
        cleanup.reopen_hook =
            Some(|| -> Result<()> { panic!("official reopen invoked after integrity failure") });
        cleanup.preserve_workspace = true;
        cleanup.workspace = Some(workspace);
        assert!(cleanup.clean().is_err());
        assert!(cleanup.reopen_official);
        assert!(workspace_path.is_dir());
        drop(cleanup);
        fs::remove_dir_all(workspace_path).expect("remove synthetic integrity workspace");
    }

    #[test]
    fn candidates_are_deleted_on_read_and_cancellation() {
        let directory = tempfile::tempdir().expect("synthetic candidate directory");
        let candidates = directory.path().join("candidates.txt");
        let cleanup = Arc::new(Mutex::new(Cleanup::default()));
        write_private_file(&candidates, b"").expect("empty candidates");
        assert!(
            valid_candidates(&candidates, &directory.path().join("unused.edb"), &cleanup)
                .expect("validate empty candidates")
                .is_empty()
        );
        assert!(!candidates.exists());
        write_private_file(&candidates, b"not-a-key").expect("invalid candidate fixture");
        assert!(
            valid_candidates(&candidates, &directory.path().join("unused.edb"), &cleanup).is_err()
        );
        assert!(!candidates.exists());

        let workspace = tempfile::tempdir().expect("synthetic cancellation workspace");
        let workspace_path = workspace.path().to_path_buf();
        let candidates = workspace_path.join("candidates.txt");
        write_private_file(&candidates, TEST_KEY.as_bytes()).expect("candidate secret fixture");
        write_private_file(&workspace_path.join("diagnosis.txt"), b"keep")
            .expect("diagnosis fixture");
        let mut cleanup = Cleanup::default();
        cleanup.workspace = Some(workspace);
        cleanup.candidate_file = Some(candidates.clone());
        cleanup.cancelled = true;
        cleanup.finish().expect("cancel cleanup");
        assert!(!candidates.exists());
        assert!(workspace_path.join("diagnosis.txt").is_file());
        drop(cleanup);
        fs::remove_dir_all(workspace_path).expect("remove synthetic preserved workspace");
    }

    #[test]
    fn cancellation_reaps_scanner_before_erasing_candidates() {
        let workspace = tempfile::tempdir().expect("synthetic scanner workspace");
        let workspace_path = workspace.path().to_path_buf();
        let candidates = workspace_path.join("candidates.txt");
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("trap 'exit 0' TERM; /bin/sleep 5; /bin/echo synthetic-key > \"$1\"")
            .arg("synthetic-scanner")
            .arg(&candidates)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command.process_group(0);
        let child = command.spawn().expect("spawn synthetic scanner writer");

        let mut cleanup = Cleanup::default();
        cleanup.workspace = Some(workspace);
        cleanup.candidate_file = Some(candidates.clone());
        cleanup.scanner = Some(child);
        cleanup.cancelled = true;
        cleanup.finish().expect("cancel and reap scanner");
        assert!(cleanup.scanner.is_none());
        std::thread::sleep(Duration::from_millis(100));
        assert!(!candidates.exists());
        assert!(workspace_path.is_dir());
        drop(cleanup);
        fs::remove_dir_all(workspace_path).expect("remove synthetic scanner workspace");
    }

    #[test]
    fn candidate_delete_failure_is_not_ignored_or_reopened_and_leaves_no_key() {
        let workspace = tempfile::tempdir().expect("synthetic deletion-failure workspace");
        let workspace_path = workspace.path().to_path_buf();
        let candidates = workspace_path.join("candidates.txt");
        write_private_file(&candidates, TEST_KEY.as_bytes()).expect("candidate secret fixture");
        write_private_file(&workspace_path.join("diagnosis.txt"), b"keep")
            .expect("diagnosis fixture");
        fs::set_permissions(&workspace_path, fs::Permissions::from_mode(0o500))
            .expect("make candidate unlink fail");

        let mut cleanup = Cleanup::default();
        cleanup.workspace = Some(workspace);
        cleanup.candidate_file = Some(candidates.clone());
        cleanup.cancelled = true;
        cleanup.reopen_official = true;
        cleanup.reopen_hook = Some(|| -> Result<()> {
            panic!("official reopen invoked after candidate deletion failure")
        });
        assert!(cleanup.finish().is_err());
        assert!(cleanup.reopen_official);
        assert_eq!(
            fs::metadata(&candidates)
                .expect("candidate file remains but must be empty")
                .len(),
            0
        );
        assert!(workspace_path.join("diagnosis.txt").is_file());

        drop(cleanup);
        fs::set_permissions(&workspace_path, fs::Permissions::from_mode(0o700))
            .expect("restore synthetic workspace permissions");
        fs::remove_dir_all(workspace_path).expect("remove synthetic preserved workspace");
    }

    #[test]
    fn valid_candidates_delete_failure_latches_reopen_block() {
        let workspace = tempfile::tempdir().expect("synthetic direct deletion workspace");
        let workspace_path = workspace.path().to_path_buf();
        let candidates = workspace_path.join("candidates.txt");
        write_private_file(&candidates, TEST_KEY.as_bytes()).expect("candidate secret fixture");
        fs::set_permissions(&workspace_path, fs::Permissions::from_mode(0o500))
            .expect("make direct candidate unlink fail");
        let cleanup = Arc::new(Mutex::new(Cleanup::default()));
        {
            let mut state = lock(&cleanup);
            state.candidate_file = Some(candidates.clone());
            state.reopen_official = true;
            state.reopen_hook = Some(|| -> Result<()> {
                panic!("official reopen invoked after direct candidate deletion failure")
            });
        }

        assert!(
            valid_candidates(&candidates, &workspace_path.join("unused.edb"), &cleanup).is_err()
        );
        assert!(lock(&cleanup).reopen_blocked);
        fs::set_permissions(&workspace_path, fs::Permissions::from_mode(0o700))
            .expect("restore direct deletion workspace permissions");
        lock(&cleanup).finish().expect("retry candidate deletion");
        assert!(!candidates.exists());
        assert!(lock(&cleanup).reopen_official);
        fs::remove_dir_all(workspace_path).expect("remove synthetic direct deletion workspace");
    }

    #[test]
    fn preserved_workspace_survives_owner_drop() {
        let workspace = tempfile::tempdir().expect("synthetic preserved workspace");
        let path = workspace.path().to_path_buf();
        write_private_file(&path.join("diagnosis.txt"), b"keep").expect("diagnosis fixture");
        let mut cleanup = Cleanup::default();
        cleanup.workspace = Some(workspace);
        cleanup.preserve_workspace = true;
        drop(cleanup);
        assert!(path.join("diagnosis.txt").is_file());
        fs::remove_dir_all(path).expect("remove synthetic preserved workspace");
    }

    #[test]
    fn successful_cleanup_reopens_once_and_preserves_requested_diagnostics() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static REOPEN_COUNT: AtomicUsize = AtomicUsize::new(0);
        fn record_reopen() -> Result<()> {
            REOPEN_COUNT.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        let workspace = tempfile::tempdir().expect("synthetic successful cleanup workspace");
        let path = workspace.path().to_path_buf();
        write_private_file(&path.join("diagnosis.txt"), b"keep").expect("diagnosis fixture");
        let mut cleanup = Cleanup::default();
        cleanup.workspace = Some(workspace);
        cleanup.preserve_workspace = true;
        cleanup.reopen_official = true;
        cleanup.reopen_hook = Some(record_reopen);
        cleanup.finish().expect("successful cleanup");
        assert_eq!(REOPEN_COUNT.load(Ordering::SeqCst), 1);
        assert!(!cleanup.reopen_official);
        assert!(cleanup.finished);
        assert!(path.join("diagnosis.txt").is_file());
        cleanup.finish().expect("idempotent cleanup");
        assert_eq!(REOPEN_COUNT.load(Ordering::SeqCst), 1);
        drop(cleanup);
        fs::remove_dir_all(path).expect("remove synthetic preserved workspace");
    }

    #[test]
    fn cleanup_failure_latches_reopen_block_across_drop() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static REOPEN_ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
        fn fail_reopen() -> Result<()> {
            REOPEN_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
            Err(ReaderError::message("synthetic reopen failure"))
        }

        let workspace = tempfile::tempdir().expect("synthetic failed reopen workspace");
        let path = workspace.path().to_path_buf();
        let mut cleanup = Cleanup::default();
        cleanup.workspace = Some(workspace);
        cleanup.reopen_official = true;
        cleanup.reopen_hook = Some(fail_reopen);
        assert!(cleanup.finish().is_err());
        assert!(cleanup.reopen_blocked);
        assert_eq!(REOPEN_ATTEMPTS.load(Ordering::SeqCst), 1);
        drop(cleanup);
        assert_eq!(REOPEN_ATTEMPTS.load(Ordering::SeqCst), 1);
        fs::remove_dir_all(path).expect("remove synthetic failed reopen workspace");
    }

    #[test]
    fn termination_failure_refuses_reopen_and_workspace_finalization() {
        let workspace = tempfile::tempdir().expect("synthetic live-process workspace");
        let workspace_path = workspace.path().to_path_buf();
        let candidates = workspace_path.join("candidates.txt");
        write_private_file(&candidates, b"not-erased-while-writer-is-live")
            .expect("synthetic live candidate");
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("trap '' TERM; /usr/bin/touch \"$1/ready\"; while :; do /bin/sleep 1; done")
            .arg("synthetic-debug")
            .arg(&workspace_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command.process_group(0);
        let child = command
            .spawn()
            .expect("spawn TERM-ignoring synthetic group");
        let pgid = child.id();
        let ready = workspace_path.join("ready");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !ready.exists() {
            assert!(Instant::now() < deadline, "synthetic group not ready");
            std::thread::sleep(Duration::from_millis(10));
        }

        let mut cleanup = Cleanup::default();
        cleanup.debug = Some(child);
        cleanup.reopen_official = true;
        cleanup.reopen_hook = Some(|| -> Result<()> {
            panic!("official reopen invoked during termination failure test")
        });
        cleanup.workspace = Some(workspace);
        cleanup.candidate_file = Some(candidates.clone());
        assert!(
            cleanup
                .clean_with_timeout(Duration::from_millis(50))
                .is_err()
        );
        assert_eq!(
            fs::read(&candidates).expect("candidate deletion waits for process termination"),
            b"not-erased-while-writer-is-live"
        );
        assert!(cleanup.reopen_official);
        assert!(cleanup.reopen_blocked);
        assert!(cleanup.debug.is_some());
        assert!(cleanup.workspace.is_some());
        assert!(cleanup.preserved_workspace.is_none());
        assert!(workspace_path.is_dir());

        let child = cleanup.debug.as_mut().expect("synthetic child");
        let _ = debug_group_signal_command(pgid, "-KILL")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = child.wait();
        cleanup.debug = None;
        cleanup.reopen_official = false;
        cleanup.finished = true;
        drop(cleanup);
    }

    #[test]
    fn scanner_cleanup_reaps_helpers_after_the_main_child_exits() {
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("/bin/sleep 30 &")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command.process_group(0);
        let mut child = command.spawn().expect("spawn exited scanner with helper");
        let pgid = child.id();
        let deadline = Instant::now() + Duration::from_secs(2);
        while child.try_wait().expect("wait for main child").is_none() {
            assert!(Instant::now() < deadline, "synthetic main child not ready");
            std::thread::sleep(Duration::from_millis(10));
        }

        let mut cleanup = Cleanup::default();
        cleanup.scanner = Some(child);
        cleanup
            .stop_scanner(PROCESS_TIMEOUT)
            .expect("reap remaining scanner helper");
        assert!(cleanup.scanner.is_none());
        assert!(!debug_group_exists(pgid).expect("inspect synthetic scanner group"));
    }

    #[test]
    fn terminate_debug_reaps_the_dedicated_process_group() {
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("/bin/sleep 30 & wait")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command.process_group(0);
        let mut child = command.spawn().expect("spawn synthetic debug group");
        let pgid = child.id();
        std::thread::sleep(Duration::from_millis(100));
        terminate_debug(&mut child).expect("terminate synthetic debug group");
        assert!(
            child
                .try_wait()
                .expect("inspect reaped main child")
                .is_some()
        );
        assert!(!debug_group_exists(pgid).expect("inspect synthetic debug group"));
    }

    #[test]
    fn fingerprint_covers_all_databases_sidecars_and_membership_changes() {
        let directory = tempfile::tempdir().expect("synthetic fingerprint directory");
        let canonical = directory.path().join("canonical");
        let legacy = directory.path().join("legacy");
        private_directory(&canonical).expect("canonical database root");
        private_directory(&legacy).expect("legacy database root");
        let selected = canonical.join("qwselected.edb");
        let other = canonical.join("qwother.edb");
        let other_wal = sidecar(&other, "-wal");
        write_private_file(&selected, b"selected").expect("selected database");
        write_private_file(&other, b"other").expect("other database");
        write_private_file(&other_wal, b"other WAL").expect("other database WAL");
        let settings = test_settings(selected.clone());
        let roots = vec![canonical, legacy];
        let baseline = database_fingerprint(&settings, &roots).expect("database baseline");
        assert!(baseline.contains_key(&selected));
        assert!(baseline.contains_key(&other));
        assert!(baseline.contains_key(&other_wal));

        fs::write(&other, b"changed other").expect("modify unselected database");
        assert_ne!(
            baseline,
            database_fingerprint(&settings, &roots).expect("detect unselected DB change")
        );
        fs::write(&other, b"other").expect("restore unselected database");

        fs::remove_file(&other_wal).expect("remove unselected WAL");
        assert_ne!(
            baseline,
            database_fingerprint(&settings, &roots).expect("detect unselected WAL removal")
        );
        write_private_file(&other_wal, b"other WAL").expect("restore other database WAL");

        let created = roots[1].join("qwcreated.edb");
        write_private_file(&created, b"created").expect("create extra database");
        assert_ne!(
            baseline,
            database_fingerprint(&settings, &roots).expect("detect database creation")
        );
        fs::remove_file(created).expect("remove extra database");
        assert_eq!(
            baseline,
            database_fingerprint(&settings, &roots).expect("restore database baseline")
        );
    }

    #[test]
    fn sha256_detects_file_changes() {
        let directory = tempfile::tempdir().expect("synthetic fingerprint directory");
        let path = directory.path().join("input.txt");
        write_private_file(&path, b"first").expect("write initial fingerprint input");
        let first = sha256_file(&path).expect("hash initial input");
        assert_eq!(first, sha256_file(&path).expect("hash unchanged input"));
        fs::write(&path, b"second").expect("modify fingerprint input");
        assert_ne!(first, sha256_file(&path).expect("hash modified input"));
    }

    #[test]
    fn debug_entitlements_contain_only_the_two_required_permissions() {
        assert_eq!(DEBUG_ENTITLEMENTS.matches("<key>").count(), 2);
        assert!(DEBUG_ENTITLEMENTS.contains("com.apple.security.get-task-allow"));
        assert!(DEBUG_ENTITLEMENTS.contains("com.apple.security.cs.disable-library-validation"));
        assert!(!DEBUG_ENTITLEMENTS.contains("com.apple.security.app-sandbox"));
        assert!(!DEBUG_ENTITLEMENTS.contains("keychain-access-groups"));
    }

    #[test]
    fn embedded_scanner_has_private_output_and_no_key_or_memory_logging() {
        assert!(LLDB_SCANNER.contains("os.O_EXCL"));
        assert!(LLDB_SCANNER.contains("0o600"));
        assert!(LLDB_SCANNER.contains("IsReadable()"));
        assert!(LLDB_SCANNER.contains("IsWritable()"));
        assert!(LLDB_SCANNER.contains("process.Detach()"));
        assert!(!LLDB_SCANNER.contains("print("));
        assert!(!LLDB_SCANNER.contains("DumpMemory"));
        assert!(!LLDB_SCANNER.contains("handle.write(data"));
    }

    #[test]
    fn scanner_candidate_permissions_are_enforced() {
        let directory = tempfile::tempdir().expect("synthetic candidate directory");
        let path = directory.path().join("candidates.txt");
        write_private_file(&path, b"").expect("private candidate file");
        ensure_private_candidate_file(&path).expect("mode 0600 is accepted");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .expect("make candidate file non-private");
        assert!(ensure_private_candidate_file(&path).is_err());
    }

    #[test]
    fn candidate_validation_accepts_correct_key_and_rejects_wrong_key() {
        let directory = tempfile::tempdir().expect("synthetic encrypted database directory");
        let database_path = directory.path().join("synthetic.edb");
        let writer = Connection::open(&database_path, false).expect("open synthetic writer");
        let pragma = Zeroizing::new(format!(
            "PRAGMA cipher='aes128cbc';\nPRAGMA kdf_iter=1;\nPRAGMA key='{TEST_KEY}';"
        ));
        writer
            .execute_batch_zeroized(&pragma)
            .expect("configure synthetic encryption");
        writer
            .execute_batch("CREATE TABLE synthetic (id INTEGER); INSERT INTO synthetic VALUES (1);")
            .expect("create synthetic schema");
        drop(writer);

        let correct = parse_candidate(TEST_KEY).expect("valid synthetic key");
        let wrong = parse_candidate(WRONG_KEY).expect("validly shaped wrong key");
        let uppercase = TEST_KEY.to_uppercase();
        assert_eq!(
            parse_candidate(&uppercase).expect("uppercase key").as_str(),
            uppercase
        );
        assert!(candidate_decrypts(&database_path, &correct));
        assert!(!candidate_decrypts(&database_path, &wrong));
    }

    #[test]
    fn invalid_or_injectable_candidates_are_rejected_before_sqlite() {
        for invalid in [
            "",
            "not-a-key",
            "g0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef00",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(parse_candidate(invalid).is_err());
        }

        let directory = tempfile::tempdir().expect("injection test directory");
        let attach_target = directory.path().join("injected.sqlite");
        let malicious = format!(
            "'; ATTACH DATABASE '{}' AS injected; --",
            attach_target.to_string_lossy()
        );
        assert!(parse_candidate(&malicious).is_err());
        assert!(!attach_target.exists());
    }
}
