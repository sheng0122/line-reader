use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::error::{ReaderError, Result};

pub const DEFAULT_KEYCHAIN_SERVICE: &str = "line-reader-dbkey";
pub(crate) const DEFAULT_DB_DIRECTORIES: &[&str] = &[
    "Library/Containers/jp.naver.line.mac/Data/Library/Containers/jp.naver.line/Data/db",
    "Library/Containers/jp.naver.line/Data/db",
];

#[derive(Clone, Debug)]
pub struct Settings {
    pub database_path: PathBuf,
    pub keychain_service: String,
    pub key_file: Option<PathBuf>,
}

impl Settings {
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            database_path: discover_database()?,
            keychain_service: std::env::var("LINE_READER_KEYCHAIN_SERVICE")
                .unwrap_or_else(|_| DEFAULT_KEYCHAIN_SERVICE.to_owned()),
            key_file: std::env::var_os("LINE_READER_KEY_FILE").map(PathBuf::from),
        })
    }

    pub fn wal_path(&self) -> PathBuf {
        let mut path = self.database_path.as_os_str().to_owned();
        path.push("-wal");
        PathBuf::from(path)
    }
}

pub fn discover_database() -> Result<PathBuf> {
    if let Some(explicit) = std::env::var_os("LINE_DB_PATH") {
        let path = PathBuf::from(explicit);
        if !path.is_file() {
            return Err(ReaderError::message(
                "LINE_DB_PATH does not point to a file",
            ));
        }
        return Ok(path);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| ReaderError::message("HOME is unavailable"))?;
    discover_database_in(&home)
}

fn discover_database_in(home: &std::path::Path) -> Result<PathBuf> {
    for directory in DEFAULT_DB_DIRECTORIES {
        let base = home.join(directory);
        if !base.is_dir() {
            continue;
        }
        let mut by_account = std::collections::HashMap::<std::ffi::OsString, PathBuf>::new();
        for entry in std::fs::read_dir(base)? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
                continue;
            };
            if name.starts_with("qw") && name.ends_with(".edb") && path.is_file() {
                let modified = path.metadata()?.modified()?;
                if by_account
                    .get(std::ffi::OsStr::new(name))
                    .is_none_or(|previous| {
                        previous
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .is_none_or(|previous_modified| modified > previous_modified)
                    })
                {
                    by_account.insert(std::ffi::OsString::from(name), path);
                }
            }
        }
        if by_account.len() > 1 {
            return Err(ReaderError::message(
                "Multiple LINE account databases found; set LINE_DB_PATH explicitly",
            ));
        }
        if by_account.len() == 1 {
            return Ok(by_account.into_values().next().expect("one account"));
        }
    }
    Err(ReaderError::actionable(
        "No LINE account database found",
        "Open LINE Desktop once, or set LINE_DB_PATH explicitly",
    ))
}

pub fn validate_key(key: &str) -> Result<&str> {
    let key = key.trim();
    if !matches!(key.len(), 32 | 64) || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ReaderError::message(
            "LINE database key must be 32 or 64 hexadecimal characters",
        ));
    }
    Ok(key)
}

fn read_keychain(service: &str) -> Result<Zeroizing<String>> {
    let output = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", service, "-w"])
        .output()?;
    if !output.status.success() {
        return Err(ReaderError::actionable(
            "LINE key unavailable",
            "Ask the user to run 'line-reader setup' in their own terminal",
        ));
    }
    let bytes = Zeroizing::new(output.stdout);
    let key = std::str::from_utf8(&bytes)?.trim();
    validate_key(key)?;
    Ok(Zeroizing::new(key.to_owned()))
}

pub fn read_key(settings: &Settings) -> Result<Zeroizing<String>> {
    if let Some(key) = std::env::var_os("LINE_DB_KEY") {
        let key = Zeroizing::new(
            key.into_string()
                .map_err(|_| ReaderError::message("LINE_DB_KEY is not UTF-8"))?,
        );
        return Ok(Zeroizing::new(validate_key(&key)?.to_owned()));
    }
    if let Some(path) = &settings.key_file {
        let contents = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|_| ReaderError::message("Cannot read LINE_READER_KEY_FILE"))?,
        );
        return Ok(Zeroizing::new(validate_key(&contents)?.to_owned()));
    }
    read_keychain(&settings.keychain_service)
}

fn security_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn store_command(service: &str, account: &str, key: &str) -> (Command, Zeroizing<String>) {
    let mut command = Command::new("/usr/bin/security");
    command.arg("-i");
    let input = Zeroizing::new(format!(
        "add-generic-password -a {} -s {} -U -w {}\n",
        security_quote(account),
        security_quote(service),
        key,
    ));
    (command, input)
}

pub fn store_key(settings: &Settings, key: &str) -> Result<()> {
    let key = validate_key(key)?;
    let account = std::env::var("USER").unwrap_or_default();
    let (mut command, input) = store_command(&settings.keychain_service, &account, key);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input.as_bytes())?;
    drop(child.stdin.take());
    if !child.wait()?.success() {
        return Err(ReaderError::message(
            "Could not store the LINE key in macOS Keychain",
        ));
    }
    let stored = read_keychain(&settings.keychain_service)?;
    if stored.as_str() != key {
        return Err(ReaderError::message(
            "Keychain verification failed after storing the LINE key",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_only_in_store_stdin() {
        let key = "0123456789abcdef0123456789abcdef";
        let (command, input) = store_command("line-reader-dbkey", "tester", key);
        assert_eq!(command.get_program(), "/usr/bin/security");
        let arguments: Vec<_> = command.get_args().collect();
        assert_eq!(arguments, &["-i"]);
        assert!(input.contains(key));
        assert!(input.starts_with("add-generic-password"));
    }

    #[test]
    fn canonical_db_path_beats_newer_legacy_path() {
        let home = tempfile::tempdir().expect("synthetic LINE home");
        let canonical = home.path().join(DEFAULT_DB_DIRECTORIES[0]);
        let legacy = home.path().join(DEFAULT_DB_DIRECTORIES[1]);
        std::fs::create_dir_all(&canonical).expect("create canonical DB directory");
        std::fs::create_dir_all(&legacy).expect("create legacy DB directory");
        let name = "qwSynthetic.edb";
        std::fs::write(canonical.join(name), b"older official database")
            .expect("write canonical DB");
        std::fs::write(legacy.join(name), b"newer debug database").expect("write legacy DB");
        let selected = discover_database_in(home.path()).expect("select canonical database");
        assert_eq!(selected, canonical.join(name));
    }
}
