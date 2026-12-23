#![allow(dead_code)]

use std::path::PathBuf;

use chrono::Local;
use line_reader_rs::{config::Settings, reader::LineRepository};
use tempfile::TempDir;
use walletkit_sqlite::{Connection, params};

pub const TEST_KEY: &str = "0123456789abcdef0123456789abcdef";

pub struct TestDatabase {
    pub writer: Connection,
    pub settings: Settings,
    pub database_path: PathBuf,
    pub now_ms: i64,
    // Keep the writer alive until every repository/CLI query is complete. The
    // directory is dropped last so the live WAL remains available throughout.
    _directory: TempDir,
}

impl TestDatabase {
    pub fn new() -> Self {
        let directory = tempfile::tempdir().expect("create synthetic database directory");
        let database_path = directory.path().join("synthetic.edb");
        let writer = Connection::open(&database_path, false).expect("open synthetic writer");
        writer
            .execute_batch_zeroized(&format!(
                "PRAGMA cipher='aes128cbc';\nPRAGMA kdf_iter=1;\nPRAGMA key='{TEST_KEY}';"
            ))
            .expect("configure AES-128-CBC encryption");
        writer
            .execute_batch("PRAGMA page_size=4096;\nPRAGMA journal_mode=WAL;")
            .expect("enable WAL journaling");
        writer
            .execute_batch(
                "CREATE TABLE _profile (_mid TEXT, _displayName TEXT);
                 CREATE TABLE _contact (
                     _mid TEXT, _displayName TEXT, _displayNameOverridden TEXT,
                     _phoneDisplayName TEXT, _targetProfileDetail TEXT, _friendDetail TEXT
                 );
                 CREATE TABLE _squareChat (_squareChatMid TEXT, _name TEXT);
                 CREATE TABLE _squareMember (_squareMemberMid TEXT, _displayName TEXT);
                 CREATE TABLE _squareBot (_botMid TEXT, _displayName TEXT);
                 CREATE TABLE _groupChat (_chatMid TEXT, _chatName TEXT);
                 CREATE TABLE _chat (
                     _id TEXT, _midType INTEGER, _lastMessage TEXT,
                     _lastUpdatedTime INTEGER, _unreadCount INTEGER
                 );
                 CREATE TABLE _message (
                     _id TEXT, _chatId TEXT, _from TEXT, _createdTime INTEGER,
                     _text TEXT, _contentType INTEGER, _contentPreview TEXT,
                     _contentInfo TEXT
                 );",
            )
            .expect("create synthetic LINE schema");

        let now_ms = Local::now().timestamp_millis();
        writer
            .execute("INSERT INTO _profile VALUES (?1, ?2)", params!["uMe", "Me"])
            .expect("insert profile");
        for (mid, name) in [("uAlice", "Alice"), ("uBob", "Bob")] {
            writer
                .execute(
                    "INSERT INTO _contact (_mid, _displayName) VALUES (?1, ?2)",
                    params![mid, name],
                )
                .expect("insert contact");
        }
        writer
            .execute(
                "INSERT INTO _groupChat VALUES (?1, ?2)",
                params!["cTeam", "產品團隊"],
            )
            .expect("insert group");
        for (chat_id, mid_type, updated_ms, unread) in [
            ("uAlice", 0_i64, now_ms - 120_000, 1_i64),
            ("cTeam", 2_i64, now_ms - 60_000, 2_i64),
        ] {
            writer
                .execute(
                    "INSERT INTO _chat VALUES (?1, ?2, NULL, ?3, ?4)",
                    params![chat_id, mid_type, updated_ms, unread],
                )
                .expect("insert chat");
        }

        let settings = Settings {
            database_path: database_path.clone(),
            keychain_service: "synthetic-tests-no-keychain".to_owned(),
            key_file: None,
        };
        let database = Self {
            writer,
            settings,
            database_path,
            now_ms,
            _directory: directory,
        };
        database.insert_message("m1", "uAlice", "uAlice", now_ms - 1_800_000, "發票已收到");
        database.insert_message("m2", "uAlice", "uMe", now_ms - 120_000, "100% 完成");
        database.insert_message("m3", "cTeam", "uBob", now_ms - 60_000, "明天開會");
        assert!(
            database.settings.wal_path().is_file(),
            "the live writer must leave a WAL sidecar for snapshot tests"
        );
        database
    }

    pub fn repository(&self) -> LineRepository {
        LineRepository::new(self.settings.clone(), TEST_KEY.to_owned())
    }

    pub fn insert_message(
        &self,
        id: &str,
        chat_id: &str,
        sender_id: &str,
        created_ms: i64,
        text: &str,
    ) {
        self.writer
            .execute(
                "INSERT INTO _message VALUES (?1, ?2, ?3, ?4, ?5, 0, NULL, NULL)",
                params![id, chat_id, sender_id, created_ms, text],
            )
            .expect("insert synthetic message");
    }

    pub fn insert_image_message(
        &self,
        id: &str,
        chat_id: &str,
        sender_id: &str,
        created_ms: i64,
        content_info: &str,
    ) {
        self.writer
            .execute(
                "INSERT INTO _message VALUES (?1, ?2, ?3, ?4, '', 1, NULL, ?5)",
                params![id, chat_id, sender_id, created_ms, content_info],
            )
            .expect("insert synthetic image message");
    }
}
