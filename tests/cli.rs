mod common;

use std::io::Write;
use std::process::{Command, Output, Stdio};

use common::{TEST_KEY, TestDatabase};
use serde_json::Value;

fn run_cli(database: &TestDatabase, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_line-reader"))
        .args(arguments)
        .env("LINE_DB_PATH", &database.database_path)
        .env("LINE_DB_KEY", TEST_KEY)
        .env(
            "LINE_READER_KEYCHAIN_SERVICE",
            "synthetic-tests-no-keychain",
        )
        .env_remove("LINE_READER_KEY_FILE")
        .output()
        .expect("run line-reader subprocess")
}

fn run_cli_without_database(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_line-reader"))
        .args(arguments)
        .env_remove("LINE_DB_PATH")
        .env_remove("LINE_DB_KEY")
        .env_remove("LINE_READER_KEY_FILE")
        .output()
        .expect("run line-reader help subprocess")
}

fn run_shell(database: &TestDatabase, input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_line-reader"))
        .arg("shell")
        .env("LINE_DB_PATH", &database.database_path)
        .env("LINE_DB_KEY", TEST_KEY)
        .env(
            "LINE_READER_KEYCHAIN_SERVICE",
            "synthetic-tests-no-keychain",
        )
        .env_remove("LINE_READER_KEY_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn line-reader shell");
    child
        .stdin
        .take()
        .expect("piped shell stdin")
        .write_all(input.as_bytes())
        .expect("write shell commands");
    child.wait_with_output().expect("wait for shell exit")
}

fn parse_json_lines(text: &str) -> Vec<Value> {
    text.lines()
        .map(|line| {
            assert!(
                line.starts_with('{') && line.ends_with('}'),
                "each response must be one compact JSON object: {line:?}"
            );
            serde_json::from_str(line).expect("parse shell JSON line")
        })
        .collect()
}

fn successful_json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "command failed with status {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("stdout must contain JSON")
}

#[test]
fn cli_status_uses_environment_credentials_and_full_integrity() {
    let database = TestDatabase::new();
    let output = run_cli(&database, &["status", "--full-check"]);
    let payload = successful_json(&output);

    assert_eq!(payload["ok"], true);
    assert_eq!(payload["messages"], 3);
    assert_eq!(payload["chats"], 2);
    assert_eq!(payload["contacts"], 2);
    assert_eq!(payload["integrity"], "integrity_check");
}

#[test]
fn cli_chats_read_search_and_recent_emit_json() {
    let database = TestDatabase::new();

    let chats_output = run_cli(&database, &["chats", "--query", "產品"]);
    let chats = successful_json(&chats_output);
    assert_eq!(chats["count"], 1);
    assert_eq!(chats["items"][0]["chatId"], "cTeam");

    let read_output = run_cli(&database, &["read", "Alice", "--limit", "1"]);
    let read = successful_json(&read_output);
    assert_eq!(read["count"], 1);
    assert_eq!(read["items"][0]["messageId"], "m2");
    assert_eq!(read["items"][0]["direction"], "outgoing");
    let cursor = read["nextCursor"].as_str().expect("older-page cursor");

    let previous_output = run_cli(
        &database,
        &["read", "Alice", "--limit", "1", "--cursor", cursor],
    );
    let previous = successful_json(&previous_output);
    assert_eq!(previous["count"], 1);
    assert_eq!(previous["items"][0]["messageId"], "m1");
    assert_eq!(previous["items"][0]["direction"], "incoming");

    let search_output = run_cli(&database, &["search", "發票", "--chat", "Alice"]);
    let search = successful_json(&search_output);
    assert_eq!(search["count"], 1);
    assert_eq!(search["items"][0]["messageId"], "m1");

    let recent_output = run_cli(&database, &["recent", "--minutes", "60"]);
    let recent = successful_json(&recent_output);
    assert_eq!(recent["count"], 3);
    assert_eq!(recent["activeChats"], 2);
}

#[test]
fn cli_not_found_chat_exits_two_and_emits_json_stderr() {
    let database = TestDatabase::new();
    let output = run_cli(&database, &["read", "不存在"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.is_empty(),
        "errors must not write JSON stdout"
    );
    let payload: Value = serde_json::from_slice(&output.stderr).expect("stderr must contain JSON");
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["error"], "Chat not found");
}

#[test]
fn cli_invalid_invocations_exit_two_and_emit_json_stderr() {
    let database = TestDatabase::new();
    let invocations: [&[&str]; 2] = [
        &["search", "x", "--order", "invalid"],
        &["status", "--definitely-unknown"],
    ];

    for arguments in invocations {
        let output = run_cli(&database, arguments);
        assert_eq!(
            output.status.code(),
            Some(2),
            "invalid arguments: {arguments:?}"
        );
        assert!(
            output.stdout.is_empty(),
            "parse errors must not write stdout: {arguments:?}"
        );
        let payload: Value = serde_json::from_slice(&output.stderr)
            .unwrap_or_else(|error| panic!("stderr must be JSON for {arguments:?}: {error}"));
        assert_eq!(payload["ok"], false);
        assert!(
            payload["error"]
                .as_str()
                .is_some_and(|message| !message.is_empty()),
            "parse error must include a message: {arguments:?}"
        );
    }
}

#[test]
fn cli_doctor_checks_metadata_without_message_contents() {
    let database = TestDatabase::new();
    let output = run_cli(&database, &["doctor"]);
    let payload = successful_json(&output);

    assert_eq!(payload["ok"], true);
    assert_eq!(payload["doctor"], true);
    assert_eq!(payload["messageContentsRead"], false);
    assert_eq!(payload["integrity"], "none");
    assert_eq!(payload["messages"], 3);
    assert_eq!(payload["chats"], 2);
    assert_eq!(payload["contacts"], 2);
}

#[test]
fn cli_status_check_none_skips_integrity_pragma() {
    let database = TestDatabase::new();
    let output = run_cli(&database, &["status", "--check", "none"]);
    let payload = successful_json(&output);

    assert_eq!(payload["ok"], true);
    assert_eq!(payload["integrity"], "none");
    assert_eq!(payload["messages"], 3);
    assert_eq!(payload["chats"], 2);
    assert_eq!(payload["contacts"], 2);
}

#[test]
fn cli_shell_pipes_compact_json_and_recovers_from_command_errors() {
    let database = TestDatabase::new();
    let output = run_shell(
        &database,
        "chats --query 產品\nsearch \"發票\"\nread 不存在\nsearch \"明天開會\"\nrefresh\nexit\n",
    );
    assert!(
        output.status.success(),
        "shell failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("UTF-8 shell stdout");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 shell stderr");
    assert!(!stdout.contains("line-reader>"));
    assert!(!stderr.contains("line-reader>"));
    let responses = parse_json_lines(&stdout);
    let errors = parse_json_lines(&stderr);

    assert_eq!(responses.len(), 4, "stdout responses: {responses:?}");
    assert_eq!(responses[0]["items"][0]["chatId"], "cTeam");
    assert_eq!(responses[1]["count"], 1);
    assert_eq!(responses[1]["items"][0]["messageId"], "m1");
    assert_eq!(responses[2]["count"], 1);
    assert_eq!(responses[2]["items"][0]["messageId"], "m3");
    assert_eq!(responses[3]["ok"], true);
    assert_eq!(responses[3]["refreshed"], true);

    assert_eq!(errors.len(), 1, "stderr responses: {errors:?}");
    assert_eq!(errors[0]["ok"], false);
    assert_eq!(errors[0]["error"], "Chat not found");
}

#[test]
fn cli_shell_help_and_version_keep_jsonl_protocol() {
    let database = TestDatabase::new();
    let output = run_shell(&database, "--version\n--help\nexit\n");
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    let errors = parse_json_lines(&String::from_utf8(output.stderr).expect("UTF-8 stderr"));
    assert_eq!(errors.len(), 2);
    assert!(errors.iter().all(|error| error["ok"] == false));
    assert!(errors.iter().all(|error| {
        error["error"]
            .as_str()
            .expect("error text")
            .contains("top level")
    }));
}

#[test]
fn cli_help_and_version_are_usable_without_database_access() {
    let help = run_cli_without_database(&["--help"]);
    assert!(
        help.status.success(),
        "help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );
    let help_text = String::from_utf8(help.stdout).expect("UTF-8 help");
    assert!(help_text.contains("Usage:"));
    assert!(help_text.contains("status"));
    assert!(help_text.contains("search"));

    let version = run_cli_without_database(&["--version"]);
    assert!(
        version.status.success(),
        "version failed: {}",
        String::from_utf8_lossy(&version.stderr)
    );
    assert_eq!(
        String::from_utf8(version.stdout)
            .expect("UTF-8 version")
            .trim(),
        format!("line-reader {}", env!("CARGO_PKG_VERSION"))
    );
}
