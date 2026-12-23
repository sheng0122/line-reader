use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::time::Duration;

use chrono::{DateTime, Local, NaiveDateTime, TimeZone};
use serde_json::{Value, json};
use tempfile::TempDir;
use walletkit_sqlite::{Connection, Row, StepResult, Value as DbValue};
use zeroize::Zeroizing;

use crate::config::{Settings, read_key, validate_key};
use crate::error::{ReaderError, Result, sqlite_error};
use crate::image::{decrypt_image_file, image_status_json, parse_content_info, write_output_image};

const REQUIRED_TABLES: &[&str] = &["_message", "_chat", "_contact"];
const IMAGE_CONTENT_TYPE: i64 = 1;
const MESSAGE_SQL: &str = "
SELECT m._id, m._chatId, m._from, m._createdTime,
       COALESCE(m._text, m._contentPreview, ''), m._contentType, m.rowid,
       COALESCE(m._contentInfo, '')
FROM _message AS m
";
// One (id, name) row per known LINE ID; IDs without a name are absent.
// Current LINE versions leave _contact._displayName empty and keep the name in
// the _targetProfileDetail JSON, with the user's own alias in _friendDetail.
// Either JSON column can also hold an empty string, hence the json_valid guards.
const NAMES_SQL: &str = "
SELECT id, max(name) AS name FROM (
    SELECT _mid AS id, COALESCE(
        NULLIF(json_extract(CASE WHEN json_valid(_friendDetail) THEN _friendDetail END,
                            '$.user.overriddenName'), ''),
        NULLIF(_displayNameOverridden, ''),
        NULLIF(json_extract(CASE WHEN json_valid(_targetProfileDetail) THEN _targetProfileDetail END,
                            '$.profileName'), ''),
        NULLIF(_displayName, ''),
        NULLIF(_phoneDisplayName, '')) AS name FROM _contact
    UNION ALL SELECT _mid, _displayName FROM _profile
    UNION ALL SELECT _chatMid, _chatName FROM _groupChat
    UNION ALL SELECT _squareChatMid, _name FROM _squareChat
    UNION ALL SELECT _squareMemberMid, _displayName FROM _squareMember
    UNION ALL SELECT _botMid, _displayName FROM _squareBot
) WHERE name <> '' GROUP BY id
";

#[derive(Clone, Copy)]
pub enum Check {
    None,
    Quick,
    Full,
}

impl Check {
    fn pragma(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Quick => Some("quick_check"),
            Self::Full => Some("integrity_check"),
        }
    }

    fn name(self) -> &'static str {
        self.pragma().unwrap_or("none")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSignature {
    device: u64,
    inode: u64,
    size: u64,
    modified_ns: i128,
}

impl FileSignature {
    fn json(&self) -> Value {
        json!([
            self.device,
            self.inode,
            self.size,
            self.modified_ns.to_string()
        ])
    }
}

pub struct Snapshot {
    _directory: TempDir,
    connection: Connection,
    main_signature: Option<FileSignature>,
    wal_signature: Option<FileSignature>,
}

impl Snapshot {
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    fn signature_json(&self) -> Value {
        json!({
            "main": self.main_signature.as_ref().map(FileSignature::json),
            "wal": self.wal_signature.as_ref().map(FileSignature::json),
        })
    }
}

fn file_signature(path: &Path) -> Result<Option<FileSignature>> {
    match fs::metadata(path) {
        Ok(metadata) => Ok(Some(FileSignature {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            modified_ns: i128::from(metadata.mtime()) * 1_000_000_000
                + i128::from(metadata.mtime_nsec()),
        })),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn sidecar(path: &Path) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push("-wal");
    PathBuf::from(value)
}

fn clone(source: &Path, destination: &Path) -> Result<()> {
    let status = Command::new("/bin/cp")
        .arg("-c")
        .arg(source)
        .arg(destination)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        let fallback = Command::new("/bin/cp")
            .arg(source)
            .arg(destination)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !fallback.success() {
            return Err(ReaderError::message("Could not copy LINE snapshot"));
        }
    }
    let mut permissions = fs::metadata(destination)?.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(destination, permissions)?;
    Ok(())
}

fn query_rows<T>(
    connection: &Connection,
    sql: &str,
    parameters: &[DbValue],
    mut mapper: impl FnMut(&Row<'_, '_>) -> T,
) -> Result<Vec<T>> {
    let mut statement = connection
        .prepare(sql)
        .map_err(|error| sqlite_error("Could not prepare LINE query", error))?;
    statement
        .bind_values(parameters)
        .map_err(|error| sqlite_error("Could not bind LINE query parameters", error))?;
    let mut rows = Vec::new();
    while let StepResult::Row(row) = statement
        .step()
        .map_err(|error| sqlite_error("Could not execute LINE query", error))?
    {
        rows.push(mapper(&row));
    }
    Ok(rows)
}

fn query_one<T>(
    connection: &Connection,
    sql: &str,
    parameters: &[DbValue],
    mapper: impl FnMut(&Row<'_, '_>) -> T,
) -> Result<T> {
    query_rows(connection, sql, parameters, mapper)?
        .into_iter()
        .next()
        .ok_or_else(|| ReaderError::message("LINE query returned no rows"))
}

fn validate_snapshot(connection: &Connection, check: Check) -> Result<()> {
    let tables = query_rows(
        connection,
        "SELECT name FROM sqlite_schema WHERE type='table'",
        &[],
        |row| row.column_text(0),
    )
    .map_err(|_| {
        ReaderError::actionable(
            "Could not decrypt LINE snapshot; verify the database key",
            "The saved key does not match; ask the user to run 'line-reader setup' in their own terminal",
        )
    })?;
    if REQUIRED_TABLES
        .iter()
        .any(|table| !tables.contains(&(*table).to_owned()))
    {
        return Err(ReaderError::actionable(
            "LINE database schema is not supported: missing required tables",
            "Run 'line-reader doctor' after LINE updates to inspect compatibility",
        ));
    }
    if let Some(pragma) = check.pragma() {
        let result = query_one(connection, &format!("PRAGMA {pragma}"), &[], |row| {
            row.column_text(0)
        })?;
        if result != "ok" {
            return Err(ReaderError::message(format!(
                "LINE snapshot failed SQLite {pragma}"
            )));
        }
    }
    Ok(())
}

fn open_snapshot_once(settings: &Settings, key: &str, check: Check) -> Result<Option<Snapshot>> {
    let directory = tempfile::tempdir()?;
    let target = directory.path().join("line.edb");
    let target_wal = sidecar(&target);
    let before = (
        file_signature(&settings.database_path)?,
        file_signature(&settings.wal_path())?,
    );
    if before.0.is_none() {
        return Err(ReaderError::actionable(
            "LINE database is unavailable",
            "Open LINE Desktop once, or set LINE_DB_PATH explicitly",
        ));
    }
    clone(&settings.database_path, &target)
        .map_err(|error| ReaderError::Retryable(error.to_string()))?;
    if settings.wal_path().exists() {
        clone(&settings.wal_path(), &target_wal)
            .map_err(|error| ReaderError::Retryable(error.to_string()))?;
    }
    let after = (
        file_signature(&settings.database_path)?,
        file_signature(&settings.wal_path())?,
    );
    if before != after {
        return Ok(None);
    }
    let connection = Connection::open(&target, true)
        .map_err(|error| sqlite_error("Could not open LINE snapshot", error))?;
    let pragma = Zeroizing::new(format!(
        "PRAGMA cipher='aes128cbc';\nPRAGMA kdf_iter=1;\nPRAGMA key='{key}';"
    ));
    connection.execute_batch_zeroized(&pragma).map_err(|_| {
        ReaderError::actionable(
            "Could not decrypt LINE snapshot; verify the database key",
            "The saved key does not match; ask the user to run 'line-reader setup' in their own terminal",
        )
    })?;
    connection
        .execute_batch("PRAGMA query_only=1")
        .map_err(|error| sqlite_error("Could not enforce read-only LINE queries", error))?;
    validate_snapshot(&connection, check)?;
    Ok(Some(Snapshot {
        _directory: directory,
        connection,
        main_signature: before.0,
        wal_signature: before.1,
    }))
}

pub fn open_snapshot(settings: &Settings, key: &str, check: Check) -> Result<Snapshot> {
    let key = validate_key(key)?;
    let mut last_error = None;
    for _attempt in 0..20 {
        match open_snapshot_once(settings, key, check) {
            Ok(Some(snapshot)) => return Ok(snapshot),
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(error) if matches!(error, ReaderError::Retryable(_)) => {
                last_error = Some(error);
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        ReaderError::message("Could not obtain a consistent LINE snapshot; try again")
    }))
}

fn iso_time(milliseconds: Option<i64>) -> Option<String> {
    milliseconds
        .and_then(|value| Local.timestamp_millis_opt(value).single())
        .map(|value| value.to_rfc3339())
}

fn parse_time(value: Option<&str>) -> Result<Option<i64>> {
    let Some(value) = value else { return Ok(None) };
    if let Ok(parsed) = DateTime::parse_from_rfc3339(value) {
        return Ok(Some(parsed.timestamp_millis()));
    }
    if let Ok(parsed) = NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f")
        && let Some(local) = Local.from_local_datetime(&parsed).single()
    {
        return Ok(Some(local.timestamp_millis()));
    }
    Err(ReaderError::message(
        "Time must be ISO 8601, for example 2026-12-20T10:00:00+08:00",
    ))
}

fn bounded_limit(value: usize) -> Result<usize> {
    if !(1..=500).contains(&value) {
        return Err(ReaderError::message("limit must be between 1 and 500"));
    }
    Ok(value)
}

fn like_pattern(value: &str) -> String {
    format!(
        "%{}%",
        value
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

#[derive(Clone)]
struct MessageRow {
    id: String,
    chat_id: String,
    sender_id: String,
    created_ms: Option<i64>,
    text: String,
    content_type: i64,
    rowid: i64,
    content_info: String,
}

fn message_row(row: &Row<'_, '_>) -> MessageRow {
    MessageRow {
        id: row.column_text(0),
        chat_id: row.column_text(1),
        sender_id: row.column_text(2),
        created_ms: (!row.is_column_null(3)).then(|| row.column_i64(3)),
        text: row.column_text(4),
        content_type: row.column_i64(5),
        rowid: row.column_i64(6),
        content_info: row.column_text(7),
    }
}

#[derive(Clone)]
struct ChatInfo {
    id: String,
    name: String,
    unread: i64,
    updated_ms: Option<i64>,
    mid_type: i64,
}

impl ChatInfo {
    fn json(&self) -> Value {
        json!({
            "chatId": self.id,
            "chat": self.name,
            "unreadCount": self.unread,
            "lastUpdatedTime": iso_time(self.updated_ms),
            "midType": self.mid_type,
            "kind": chat_kind(&self.id),
        })
    }
}

fn chat_kind(chat_id: &str) -> &'static str {
    match chat_id.as_bytes().first() {
        Some(b'u') => "direct",
        Some(b'c') => "group",
        Some(b'r') => "room",
        _ => "unknown",
    }
}

struct DisplayNames(HashMap<String, String>);

impl DisplayNames {
    fn load(connection: &Connection) -> Result<Self> {
        let names = query_rows(connection, NAMES_SQL, &[], |row| {
            (row.column_text(0), row.column_text(1))
        })?;
        Ok(Self(names.into_iter().collect()))
    }

    fn get<'a>(&'a self, id: &'a str) -> &'a str {
        self.0.get(id).map_or(id, String::as_str)
    }
}

fn message_json(row: &MessageRow, names: &DisplayNames, self_mid: Option<&str>) -> Value {
    let mut obj = json!({
        "messageId": row.id,
        "chatId": row.chat_id,
        "chat": names.get(&row.chat_id),
        "senderId": row.sender_id,
        "sender": names.get(&row.sender_id),
        "direction": if self_mid == Some(row.sender_id.as_str()) { "outgoing" } else { "incoming" },
        "createdTime": iso_time(row.created_ms),
        "text": row.text,
        "contentType": row.content_type,
        "rowid": row.rowid,
    });
    if row.content_type == IMAGE_CONTENT_TYPE {
        obj.as_object_mut().expect("message object").insert(
            "image".to_owned(),
            image_status_json(Some(&row.content_info)),
        );
    }
    obj
}

fn make_cursor(direction: &str, row: &MessageRow) -> String {
    let timestamp = row
        .created_ms
        .map_or_else(|| "null".to_owned(), |value| value.to_string());
    format!("{direction}:{timestamp}:{}", row.rowid)
}

fn parse_cursor(
    cursor: Option<&str>,
    direction: &str,
) -> Result<(String, Option<i64>, Option<i64>)> {
    if let Some(cursor) = cursor {
        let parts: Vec<_> = cursor.split(':').collect();
        if parts.len() != 3 || !matches!(parts[0], "older" | "newer") {
            return Err(ReaderError::message("Invalid pagination cursor"));
        }
        let timestamp = if parts[1] == "null" {
            None
        } else {
            Some(
                parts[1]
                    .parse::<i64>()
                    .map_err(|_| ReaderError::message("Invalid pagination cursor"))?,
            )
        };
        let rowid = parts[2]
            .parse::<i64>()
            .map_err(|_| ReaderError::message("Invalid pagination cursor"))?;
        return Ok((parts[0].to_owned(), timestamp, Some(rowid)));
    }
    if !matches!(direction, "older" | "newer") {
        return Err(ReaderError::message("direction must be 'older' or 'newer'"));
    }
    Ok((direction.to_owned(), None, None))
}

pub struct LineRepository {
    settings: Settings,
    key: Zeroizing<String>,
    reuse_snapshot: Cell<bool>,
    snapshot_cache: RefCell<Option<Rc<Snapshot>>>,
    names_cache: RefCell<Option<Rc<DisplayNames>>>,
    self_mid_cache: RefCell<Option<Option<String>>>,
}

impl LineRepository {
    pub fn new(settings: Settings, key: impl Into<Zeroizing<String>>) -> Self {
        Self {
            settings,
            key: key.into(),
            reuse_snapshot: Cell::new(false),
            snapshot_cache: RefCell::new(None),
            names_cache: RefCell::new(None),
            self_mid_cache: RefCell::new(None),
        }
    }

    pub fn from_env() -> Result<Self> {
        let settings = Settings::from_env()?;
        let key = read_key(&settings)?;
        Ok(Self::new(settings, key))
    }

    fn connection(&self, check: Check) -> Result<Rc<Snapshot>> {
        if self.reuse_snapshot.get() {
            if self.snapshot_cache.borrow().is_none() {
                let snapshot = Rc::new(open_snapshot(&self.settings, &self.key, Check::None)?);
                *self.snapshot_cache.borrow_mut() = Some(snapshot);
            }
            let snapshot = self
                .snapshot_cache
                .borrow()
                .clone()
                .expect("session snapshot");
            if check.pragma().is_some() {
                validate_snapshot(snapshot.connection(), check)?;
            }
            return Ok(snapshot);
        }
        Ok(Rc::new(open_snapshot(&self.settings, &self.key, check)?))
    }

    pub fn start_session(&self) -> Result<()> {
        if self.reuse_snapshot.get() {
            return Ok(());
        }
        let snapshot = Rc::new(open_snapshot(&self.settings, &self.key, Check::None)?);
        *self.snapshot_cache.borrow_mut() = Some(snapshot);
        *self.names_cache.borrow_mut() = None;
        *self.self_mid_cache.borrow_mut() = None;
        self.reuse_snapshot.set(true);
        Ok(())
    }

    pub fn refresh_session(&self) -> Result<()> {
        if !self.reuse_snapshot.get() {
            return Err(ReaderError::message("No active shell session"));
        }
        let snapshot = Rc::new(open_snapshot(&self.settings, &self.key, Check::None)?);
        *self.snapshot_cache.borrow_mut() = Some(snapshot);
        *self.names_cache.borrow_mut() = None;
        *self.self_mid_cache.borrow_mut() = None;
        Ok(())
    }

    pub fn end_session(&self) {
        self.reuse_snapshot.set(false);
        *self.snapshot_cache.borrow_mut() = None;
        *self.names_cache.borrow_mut() = None;
        *self.self_mid_cache.borrow_mut() = None;
    }

    pub fn verify_key(settings: &Settings, key: &str) -> Result<()> {
        drop(open_snapshot(settings, key, Check::Quick)?);
        Ok(())
    }

    pub fn status(&self, full_check: bool) -> Result<Value> {
        self.status_with_check(if full_check {
            Check::Full
        } else {
            Check::Quick
        })
    }

    pub fn status_with_check(&self, check: Check) -> Result<Value> {
        let snapshot = self.connection(check)?;
        let connection = snapshot.connection();
        let messages = query_one(connection, "SELECT count(*) FROM _message", &[], |row| {
            row.column_i64(0)
        })?;
        let chats = query_one(connection, "SELECT count(*) FROM _chat", &[], |row| {
            row.column_i64(0)
        })?;
        let contacts = query_one(connection, "SELECT count(*) FROM _contact", &[], |row| {
            row.column_i64(0)
        })?;
        let latest = query_one(
            connection,
            "SELECT max(_createdTime) FROM _message",
            &[],
            |row| (!row.is_column_null(0)).then(|| row.column_i64(0)),
        )?;
        Ok(json!({
            "ok": true,
            "readOnly": true,
            "messages": messages,
            "chats": chats,
            "contacts": contacts,
            "latestMessageTime": iso_time(latest),
            "coverage": "Only messages synced/downloaded to this Mac",
            "integrity": check.name(),
            "databaseFile": self.settings.database_path.file_name().and_then(|v| v.to_str()),
            "sourceSignature": snapshot.signature_json(),
        }))
    }

    fn chat_rows(
        &self,
        connection: &Connection,
        query: Option<&str>,
        limit: Option<usize>,
        exact: bool,
    ) -> Result<Vec<ChatInfo>> {
        let mut sql = format!(
            "SELECT c._id, COALESCE(n.name, c._id), c._unreadCount, c._lastUpdatedTime, c._midType
             FROM _chat AS c
             LEFT JOIN ({NAMES_SQL}) AS n ON n.id = c._id"
        );
        let mut parameters = Vec::new();
        if let Some(query) = query {
            let operator = if exact { "= ?" } else { "LIKE ? ESCAPE '\\'" };
            sql.push_str(&format!(
                " WHERE c._id = ? OR COALESCE(n.name, c._id) {operator}"
            ));
            parameters.push(DbValue::Text(query.to_owned()));
            parameters.push(DbValue::Text(if exact {
                query.to_owned()
            } else {
                like_pattern(query)
            }));
        }
        sql.push_str(" ORDER BY c._lastUpdatedTime DESC");
        if let Some(limit) = limit {
            sql.push_str(" LIMIT ?");
            parameters.push(DbValue::Integer(bounded_limit(limit)? as i64));
        }
        query_rows(connection, &sql, &parameters, |row| ChatInfo {
            id: row.column_text(0),
            name: row.column_text(1),
            unread: row.column_i64(2),
            updated_ms: (!row.is_column_null(3)).then(|| row.column_i64(3)),
            mid_type: row.column_i64(4),
        })
    }

    pub fn list_chats(&self, limit: usize, query: Option<&str>) -> Result<Value> {
        let snapshot = self.connection(Check::None)?;
        let rows = self.chat_rows(snapshot.connection(), query, Some(limit), false)?;
        let items: Vec<_> = rows.iter().map(ChatInfo::json).collect();
        Ok(json!({"items": items, "count": items.len()}))
    }

    fn resolve_chat(&self, connection: &Connection, chat: &str) -> Result<ChatInfo> {
        let exact = self.chat_rows(connection, Some(chat), None, true)?;
        if exact.len() == 1 {
            return Ok(exact[0].clone());
        }
        if exact.len() > 1 {
            return Err(ReaderError::AmbiguousChat(
                exact
                    .iter()
                    .map(|row| row.id.clone())
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }
        let candidates = self.chat_rows(connection, Some(chat), Some(500), false)?;
        if candidates.len() == 1 {
            return Ok(candidates[0].clone());
        }
        if candidates.is_empty() {
            return Err(ReaderError::message("Chat not found"));
        }
        Err(ReaderError::AmbiguousChat(
            candidates
                .iter()
                .map(|row| row.id.clone())
                .collect::<Vec<_>>()
                .join(", "),
        ))
    }

    fn self_mid(&self, connection: &Connection) -> Result<Option<String>> {
        Ok(query_rows(
            connection,
            "SELECT _mid FROM _profile ORDER BY rowid LIMIT 1",
            &[],
            |row| row.column_text(0),
        )?
        .into_iter()
        .next())
    }

    fn names(&self, connection: &Connection) -> Result<Rc<DisplayNames>> {
        if self.reuse_snapshot.get() {
            if self.names_cache.borrow().is_none() {
                let names = Rc::new(DisplayNames::load(connection)?);
                *self.names_cache.borrow_mut() = Some(names);
            }
            return Ok(self.names_cache.borrow().clone().expect("cached names"));
        }
        Ok(Rc::new(DisplayNames::load(connection)?))
    }

    fn current_self_mid(&self, connection: &Connection) -> Result<Option<String>> {
        if self.reuse_snapshot.get() {
            if self.self_mid_cache.borrow().is_none() {
                *self.self_mid_cache.borrow_mut() = Some(self.self_mid(connection)?);
            }
            return Ok(self
                .self_mid_cache
                .borrow()
                .clone()
                .expect("cached self mid"));
        }
        self.self_mid(connection)
    }

    fn messages_json(&self, connection: &Connection, rows: &[MessageRow]) -> Result<Vec<Value>> {
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let names = self.names(connection)?;
        let self_mid = self.current_self_mid(connection)?;
        Ok(rows
            .iter()
            .map(|row| message_json(row, &names, self_mid.as_deref()))
            .collect())
    }

    pub fn get_messages(
        &self,
        chat: &str,
        limit: usize,
        before: Option<&str>,
        after: Option<&str>,
        cursor: Option<&str>,
        direction: &str,
    ) -> Result<Value> {
        let limit = bounded_limit(limit)?;
        let before_ms = parse_time(before)?;
        let after_ms = parse_time(after)?;
        let (direction, cursor_ms, cursor_rowid) = parse_cursor(cursor, direction)?;
        let snapshot = self.connection(Check::None)?;
        let connection = snapshot.connection();
        let resolved = self.resolve_chat(connection, chat)?;
        let mut clauses = vec!["m._chatId = ?".to_owned()];
        let mut parameters = vec![DbValue::Text(resolved.id.clone())];
        if let Some(value) = before_ms {
            clauses.push("m._createdTime < ?".to_owned());
            parameters.push(DbValue::Integer(value));
        }
        if let Some(value) = after_ms {
            clauses.push("m._createdTime > ?".to_owned());
            parameters.push(DbValue::Integer(value));
        }
        if let Some(rowid) = cursor_rowid {
            if let Some(timestamp) = cursor_ms {
                let comparison = if direction == "older" { "<" } else { ">" };
                let null_clause = if direction == "older" {
                    " OR m._createdTime IS NULL"
                } else {
                    ""
                };
                clauses.push(format!(
                    "(m._createdTime {comparison} ? OR (m._createdTime = ? AND m.rowid {comparison} ?){null_clause})"
                ));
                parameters.extend([
                    DbValue::Integer(timestamp),
                    DbValue::Integer(timestamp),
                    DbValue::Integer(rowid),
                ]);
            } else {
                if direction == "older" {
                    clauses.push("(m._createdTime IS NULL AND m.rowid < ?)".to_owned());
                } else {
                    clauses.push(
                        "(m._createdTime IS NOT NULL OR (m._createdTime IS NULL AND m.rowid > ?))"
                            .to_owned(),
                    );
                }
                parameters.push(DbValue::Integer(rowid));
            }
        }
        let order = if direction == "older" { "DESC" } else { "ASC" };
        let sql = format!(
            "{MESSAGE_SQL} WHERE {} ORDER BY m._createdTime {order}, m.rowid {order} LIMIT ?",
            clauses.join(" AND ")
        );
        parameters.push(DbValue::Integer((limit + 1) as i64));
        let mut rows = query_rows(connection, &sql, &parameters, message_row)?;
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        if direction == "older" {
            rows.reverse();
        }
        let next_cursor = if has_more {
            rows.first()
                .filter(|_| direction == "older")
                .or_else(|| rows.last().filter(|_| direction == "newer"))
                .map(|row| make_cursor(&direction, row))
        } else {
            None
        };
        Ok(json!({
            "chatId": resolved.id,
            "chat": resolved.name,
            "items": self.messages_json(connection, &rows)?,
            "count": rows.len(),
            "hasMore": has_more,
            "direction": direction,
            "nextCursor": next_cursor,
            "coverage": "Only messages present in the local LINE database",
        }))
    }

    pub fn search_messages(
        &self,
        query: &str,
        limit: usize,
        chat: Option<&str>,
        since: Option<&str>,
        until: Option<&str>,
        order: &str,
    ) -> Result<Value> {
        if query.is_empty() {
            return Err(ReaderError::message("query must not be empty"));
        }
        if !matches!(order, "index" | "time") {
            return Err(ReaderError::message("order must be 'index' or 'time'"));
        }
        let limit = bounded_limit(limit)?;
        let since_ms = parse_time(since)?;
        let until_ms = parse_time(until)?;
        let snapshot = self.connection(Check::None)?;
        let connection = snapshot.connection();
        let mut clauses = vec!["m._text LIKE ? ESCAPE '\\'".to_owned()];
        let mut parameters = vec![DbValue::Text(like_pattern(query))];
        if let Some(chat) = chat {
            let resolved = self.resolve_chat(connection, chat)?;
            clauses.push("m._chatId = ?".to_owned());
            parameters.push(DbValue::Text(resolved.id));
        }
        if let Some(value) = since_ms {
            clauses.push("m._createdTime >= ?".to_owned());
            parameters.push(DbValue::Integer(value));
        }
        if let Some(value) = until_ms {
            clauses.push("m._createdTime < ?".to_owned());
            parameters.push(DbValue::Integer(value));
        }
        let ordering = if order == "time" {
            " ORDER BY m._createdTime DESC, m.rowid DESC"
        } else {
            " ORDER BY m.rowid DESC"
        };
        let sql = format!(
            "{MESSAGE_SQL} WHERE {}{ordering} LIMIT ?",
            clauses.join(" AND ")
        );
        parameters.push(DbValue::Integer(limit as i64));
        let rows = query_rows(connection, &sql, &parameters, message_row)?;
        Ok(json!({
            "query": query,
            "items": self.messages_json(connection, &rows)?,
            "count": rows.len(),
            "order": order,
        }))
    }

    pub fn recent_activity(&self, minutes: usize, limit: usize) -> Result<Value> {
        if !(1..=10080).contains(&minutes) {
            return Err(ReaderError::message("minutes must be between 1 and 10080"));
        }
        let limit = bounded_limit(limit)?;
        let threshold = Local::now().timestamp_millis() - (minutes as i64) * 60_000;
        let snapshot = self.connection(Check::None)?;
        let connection = snapshot.connection();
        let active_chats = query_rows(
            connection,
            "SELECT _id FROM _chat WHERE _lastUpdatedTime >= ?",
            &[DbValue::Integer(threshold)],
            |row| row.column_text(0),
        )?;
        let mut rows = Vec::new();
        for chat_id in &active_chats {
            let sql = format!(
                "{MESSAGE_SQL} WHERE m._chatId = ? AND m._createdTime >= ?
                 ORDER BY m._createdTime DESC, m.rowid DESC LIMIT ?"
            );
            rows.extend(query_rows(
                connection,
                &sql,
                &[
                    DbValue::Text(chat_id.clone()),
                    DbValue::Integer(threshold),
                    DbValue::Integer((limit + 1) as i64),
                ],
                message_row,
            )?);
        }
        rows.sort_by_key(|row| (row.created_ms.unwrap_or(i64::MIN), row.rowid));
        rows.reverse();
        let truncated = rows.len() > limit;
        rows.truncate(limit);
        rows.reverse();
        Ok(json!({
            "minutes": minutes,
            "items": self.messages_json(connection, &rows)?,
            "count": rows.len(),
            "truncated": truncated,
            "activeChats": active_chats.len(),
        }))
    }

    pub fn extract_image(
        &self,
        message_id: &str,
        out: Option<&Path>,
        prefer_thumbnail: bool,
    ) -> Result<Value> {
        if message_id.is_empty() {
            return Err(ReaderError::message("messageId must not be empty"));
        }
        let snapshot = self.connection(Check::None)?;
        let connection = snapshot.connection();
        let sql = format!("{MESSAGE_SQL} WHERE m._id = ? ORDER BY m.rowid DESC LIMIT 1");
        let row = query_rows(
            connection,
            &sql,
            &[DbValue::Text(message_id.to_owned())],
            message_row,
        )?
        .into_iter()
        .next()
        .ok_or_else(|| ReaderError::message("Message not found"))?;

        if row.content_type != IMAGE_CONTENT_TYPE {
            return Err(ReaderError::message(format!(
                "Message is not an image (contentType={})",
                row.content_type
            )));
        }

        let parsed = parse_content_info(Some(&row.content_info), prefer_thumbnail);
        let candidate = parsed.candidate.ok_or_else(|| {
            ReaderError::actionable(
                "No cached image file found on this Mac for this message",
                "Open the image once in LINE Desktop so it caches locally, then retry",
            )
        })?;

        let decrypted = decrypt_image_file(
            &candidate.path,
            &self.key,
            parsed.key_material.as_deref().map(String::as_str),
        )?;
        let (output_path, is_temp) =
            write_output_image(&row.id, decrypted.metadata.extension, &decrypted.bytes, out)?;

        Ok(json!({
            "ok": true,
            "messageId": row.id,
            "chatId": row.chat_id,
            "kind": candidate.kind.as_str(),
            "source": candidate.source,
            "format": decrypted.metadata.format,
            "width": decrypted.metadata.width,
            "height": decrypted.metadata.height,
            "bytes": decrypted.bytes.len(),
            "encrypted": decrypted.encrypted,
            "path": output_path,
            "temporary": is_temp,
        }))
    }
}
