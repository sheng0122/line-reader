use std::ffi::OsString;
use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum, error::ErrorKind};
use zeroize::Zeroizing;

use crate::config::{Settings, store_key};
use crate::error::{ReaderError, Result};
use crate::reader::LineRepository;

#[derive(Parser)]
#[command(
    name = "line-reader",
    version,
    about = "Read-only, on-demand LINE Desktop snapshots for this Mac",
    long_about = "Query LINE Desktop without opening or modifying its live database. Every command creates an isolated current snapshot and prints JSON to stdout.",
    color = clap::ColorChoice::Never
)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Show local coverage, counts and snapshot integrity")]
    Status {
        #[arg(
            long,
            help = "Run full integrity_check instead of quick_check",
            conflicts_with = "check"
        )]
        full_check: bool,
        #[arg(long, value_enum, default_value_t = CheckMode::Quick, help = "Integrity check depth")]
        check: CheckMode,
    },
    #[command(about = "Check DB, key, permissions and schema without reading message content")]
    Doctor,
    #[command(about = "List recent chats with stable chat IDs")]
    Chats {
        #[arg(long, help = "Filter chat ID or display name")]
        query: Option<String>,
        #[arg(long, default_value_t = 20, help = "Maximum chats, 1–500")]
        limit: usize,
    },
    #[command(about = "Read incoming and outgoing messages from one chat")]
    Read {
        #[arg(help = "chatId or an unambiguous chat name")]
        chat: String,
        #[arg(long, default_value_t = 100, help = "Maximum messages, 1–500")]
        limit: usize,
        #[arg(long, help = "Only messages before this ISO 8601 time")]
        before: Option<String>,
        #[arg(long, help = "Only messages after this ISO 8601 time")]
        after: Option<String>,
        #[arg(long, help = "Resume from the previous response's nextCursor")]
        cursor: Option<String>,
        #[arg(long, value_enum, default_value_t = Direction::Older, help = "Pagination direction")]
        direction: Direction,
    },
    #[command(about = "Search literal message text, optionally scoped by chat and time")]
    Search {
        #[arg(help = "Literal text to find; % and _ are not wildcards")]
        query: String,
        #[arg(long, help = "Optional chatId or unambiguous chat name")]
        chat: Option<String>,
        #[arg(long, default_value_t = 50, help = "Maximum matches, 1–500")]
        limit: usize,
        #[arg(long, help = "ISO 8601 inclusive lower bound")]
        since: Option<String>,
        #[arg(long, help = "ISO 8601 exclusive upper bound")]
        until: Option<String>,
        #[arg(long, value_enum, default_value_t = SearchOrder::Index,
            help = "index: fast insertion order; time: exact event-time order")]
        order: SearchOrder,
    },
    #[command(about = "Read activity from the last N minutes")]
    Recent {
        #[arg(long, default_value_t = 60, help = "Lookback minutes, 1–10080")]
        minutes: usize,
        #[arg(long, default_value_t = 200, help = "Maximum messages, 1–500")]
        limit: usize,
    },
    #[command(about = "Decrypt one cached image message to a local file")]
    Image {
        #[arg(help = "messageId of an image message (contentType = 1)")]
        message_id: String,
        #[arg(
            long,
            help = "Destination file or directory; defaults to a private temp file"
        )]
        out: Option<PathBuf>,
        #[arg(long, help = "Prefer the thumbnail even if an original is cached")]
        thumb: bool,
    },
    #[command(about = "Reuse one snapshot for interactive or stdin batch queries")]
    Shell,
    #[command(about = "Verify a new LINE key, then store it in macOS Keychain")]
    StoreKey,
    #[command(about = "One-time guided setup: capture, verify and save your own LINE key")]
    Setup {
        #[arg(
            long,
            help = "Skip the risk confirmation prompt; QR-login confirmation is still required"
        )]
        yes: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Direction {
    Older,
    Newer,
}

impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Older => "older",
            Self::Newer => "newer",
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum SearchOrder {
    Index,
    Time,
}

impl SearchOrder {
    fn as_str(self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Time => "time",
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CheckMode {
    None,
    Quick,
    Full,
}

impl CheckMode {
    fn as_check(self) -> crate::reader::Check {
        match self {
            Self::None => crate::reader::Check::None,
            Self::Quick => crate::reader::Check::Quick,
            Self::Full => crate::reader::Check::Full,
        }
    }
}

fn emit(value: serde_json::Value, compact: bool) -> Result<()> {
    if compact {
        println!("{}", serde_json::to_string(&value)?);
    } else {
        println!("{}", serde_json::to_string_pretty(&value)?);
    }
    Ok(())
}

fn emit_error(error: &ReaderError) {
    eprintln!(
        "{}",
        serde_json::json!({"ok": false, "error": error.to_string(), "hint": error.hint()})
    );
}

fn parse_arguments<I, T>(arguments: I, allow_plain_help: bool) -> Result<Option<Cli>>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match Cli::try_parse_from(arguments) {
        Ok(cli) => Ok(Some(cli)),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) && allow_plain_help =>
        {
            print!("{error}");
            Ok(None)
        }
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            Err(ReaderError::message(
                "help/version are only available at the top level",
            ))
        }
        Err(error) => Err(ReaderError::message(error.to_string())),
    }
}

fn store_key_command() -> Result<()> {
    let settings = Settings::from_env()?;
    let key = Zeroizing::new(
        rpassword::prompt_password("LINE database key (hidden): ")
            .map_err(|error| ReaderError::message(error.to_string()))?,
    );
    LineRepository::verify_key(&settings, &key)?;
    store_key(&settings, &key)?;
    emit(
        serde_json::json!({
            "ok": true,
            "stored": "macOS Keychain",
            "service": settings.keychain_service,
            "verified": true,
        }),
        false,
    )
}

fn execute(command: Command, repository: &LineRepository, compact: bool) -> Result<()> {
    let value = match command {
        Command::Status { full_check, check } => {
            let check = if full_check { CheckMode::Full } else { check };
            if matches!(check, CheckMode::Full) && std::io::stderr().is_terminal() {
                eprintln!("Running full integrity_check; this can take several seconds…");
            }
            repository.status_with_check(check.as_check())?
        }
        Command::Doctor => {
            let mut result = repository.status_with_check(crate::reader::Check::None)?;
            result.as_object_mut().expect("status object").extend([
                ("doctor".to_owned(), serde_json::json!(true)),
                ("messageContentsRead".to_owned(), serde_json::json!(false)),
            ]);
            result
        }
        Command::Chats { query, limit } => repository.list_chats(limit, query.as_deref())?,
        Command::Read {
            chat,
            limit,
            before,
            after,
            cursor,
            direction,
        } => repository.get_messages(
            &chat,
            limit,
            before.as_deref(),
            after.as_deref(),
            cursor.as_deref(),
            direction.as_str(),
        )?,
        Command::Search {
            query,
            chat,
            limit,
            since,
            until,
            order,
        } => repository.search_messages(
            &query,
            limit,
            chat.as_deref(),
            since.as_deref(),
            until.as_deref(),
            order.as_str(),
        )?,
        Command::Recent { minutes, limit } => repository.recent_activity(minutes, limit)?,
        Command::Image {
            message_id,
            out,
            thumb,
        } => repository.extract_image(&message_id, out.as_deref(), thumb)?,
        Command::Shell => return Err(ReaderError::message("Already running a shell")),
        Command::StoreKey => {
            return Err(ReaderError::message(
                "store-key is only available at the top level",
            ));
        }
        Command::Setup { .. } => {
            return Err(ReaderError::message(
                "setup is only available at the top level",
            ));
        }
    };
    emit(value, compact)
}

struct SessionGuard<'a>(&'a LineRepository);

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        self.0.end_session();
    }
}

fn run_shell(repository: &LineRepository) -> Result<()> {
    repository.start_session()?;
    let _guard = SessionGuard(repository);
    let interactive = std::io::stdin().is_terminal();
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    loop {
        if interactive {
            eprint!("line-reader> ");
            std::io::stderr().flush()?;
        }
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            break;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if matches!(line, "exit" | "quit") {
            break;
        }
        if line == "refresh" {
            match repository.refresh_session() {
                Ok(()) => emit(serde_json::json!({"ok": true, "refreshed": true}), true)?,
                Err(error) => emit_error(&error),
            }
            continue;
        }
        let result = (|| -> Result<()> {
            let words = shell_words::split(line)
                .map_err(|error| ReaderError::message(error.to_string()))?;
            let arguments = std::iter::once(OsString::from("line-reader"))
                .chain(words.into_iter().map(OsString::from));
            let Some(cli) = parse_arguments(arguments, false)? else {
                return Ok(());
            };
            execute(cli.command, repository, true)
        })();
        if let Err(error) = result {
            emit_error(&error);
        }
    }
    Ok(())
}

pub fn run() -> Result<()> {
    let Some(cli) = parse_arguments(std::env::args_os(), true)? else {
        return Ok(());
    };
    match cli.command {
        Command::StoreKey => store_key_command(),
        Command::Setup { yes } => {
            let settings = Settings::from_env()?;
            emit(crate::setup::run(&settings, yes)?, false)
        }
        Command::Shell => run_shell(&LineRepository::from_env()?),
        command => execute(command, &LineRepository::from_env()?, false),
    }
}
