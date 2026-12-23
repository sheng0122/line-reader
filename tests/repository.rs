mod common;

use common::TestDatabase;
use line_reader_rs::error::ReaderError;
use serde_json::Value;

fn message_ids(payload: &Value) -> Vec<&str> {
    payload["items"]
        .as_array()
        .expect("items array")
        .iter()
        .map(|item| item["messageId"].as_str().expect("message ID"))
        .collect()
}

#[test]
fn status_runs_full_integrity_on_explicit_settings_and_key() {
    let database = TestDatabase::new();
    assert_eq!(database.settings.database_path, database.database_path);
    assert!(database.settings.key_file.is_none());

    let status = database
        .repository()
        .status(true)
        .expect("full integrity status");

    assert_eq!(status["ok"], true);
    assert_eq!(status["readOnly"], true);
    assert_eq!(status["messages"], 3);
    assert_eq!(status["chats"], 2);
    assert_eq!(status["contacts"], 2);
    assert_eq!(status["integrity"], "integrity_check");
    assert_eq!(status["databaseFile"], "synthetic.edb");
    assert!(status["latestMessageTime"].is_string());
    assert!(status["sourceSignature"]["main"].is_array());
    assert!(status["sourceSignature"]["wal"].is_array());
}

#[test]
fn list_chats_filters_by_group_display_name() {
    let database = TestDatabase::new();
    let chats = database
        .repository()
        .list_chats(20, Some("產品"))
        .expect("filter chats");

    assert_eq!(chats["count"], 1);
    assert_eq!(chats["items"][0]["chatId"], "cTeam");
    assert_eq!(chats["items"][0]["chat"], "產品團隊");
    assert_eq!(chats["items"][0]["kind"], "group");
    assert_eq!(chats["items"][0]["unreadCount"], 2);
}

#[test]
fn get_messages_resolves_chat_names_and_marks_direction() {
    let database = TestDatabase::new();
    let repository = database.repository();
    let messages = repository
        .get_messages("Alice", 100, None, None, None, "older")
        .expect("resolve Alice and read messages");

    assert_eq!(messages["chatId"], "uAlice");
    assert_eq!(messages["chat"], "Alice");
    assert_eq!(messages["count"], 2);
    assert_eq!(message_ids(&messages), ["m1", "m2"]);
    assert_eq!(messages["items"][0]["direction"], "incoming");
    assert_eq!(messages["items"][0]["text"], "發票已收到");
    assert_eq!(messages["items"][1]["direction"], "outgoing");
    assert_eq!(messages["items"][1]["text"], "100% 完成");

    let by_id = repository
        .get_messages("uAlice", 1, None, None, None, "older")
        .expect("resolve explicit chat ID");
    assert_eq!(by_id["chatId"], "uAlice");
    assert_eq!(message_ids(&by_id), ["m2"]);
}

#[test]
fn search_is_literal_scoped_and_can_return_no_matches() {
    let database = TestDatabase::new();
    let repository = database.repository();

    let invoice = repository
        .search_messages("發票", 50, Some("Alice"), None, None, "index")
        .expect("scoped literal search");
    assert_eq!(invoice["count"], 1);
    assert_eq!(message_ids(&invoice), ["m1"]);

    let percent = repository
        .search_messages("%", 50, None, None, None, "index")
        .expect("percent is not a wildcard");
    assert_eq!(percent["count"], 1);
    assert_eq!(message_ids(&percent), ["m2"]);
    assert_eq!(percent["items"][0]["text"], "100% 完成");

    let empty = repository
        .search_messages("不存在", 50, None, None, None, "index")
        .expect("empty search result");
    assert_eq!(empty["count"], 0);
    assert_eq!(empty["items"], serde_json::json!([]));
}

#[test]
fn recent_activity_returns_all_recent_messages_in_time_order() {
    let database = TestDatabase::new();
    let recent = database
        .repository()
        .recent_activity(60, 200)
        .expect("recent activity");

    assert_eq!(recent["minutes"], 60);
    assert_eq!(recent["count"], 3);
    assert_eq!(recent["activeChats"], 2);
    assert_eq!(recent["truncated"], false);
    assert_eq!(message_ids(&recent), ["m1", "m2", "m3"]);
}

#[test]
fn newly_committed_message_is_visible_to_the_next_repository_query() {
    let database = TestDatabase::new();
    let repository = database.repository();
    let before = repository
        .search_messages("即時", 50, None, None, None, "index")
        .expect("initial search");
    assert_eq!(before["count"], 0);

    database.insert_message("m4", "cTeam", "uBob", 1_797_764_000_000, "即時更新");

    let after = repository
        .search_messages("即時", 50, None, None, None, "index")
        .expect("fresh snapshot search");
    assert_eq!(after["count"], 1);
    assert_eq!(message_ids(&after), ["m4"]);
}

#[test]
fn duplicate_display_names_require_an_explicit_chat_id() {
    let database = TestDatabase::new();
    for chat_id in ["uDup1", "uDup2"] {
        database
            .writer
            .execute(
                "INSERT INTO _contact (_mid, _displayName) VALUES (?1, '同名')",
                walletkit_sqlite::params![chat_id],
            )
            .expect("insert duplicate contact");
        database
            .writer
            .execute(
                "INSERT INTO _chat VALUES (?1, 0, NULL, 1, 0)",
                walletkit_sqlite::params![chat_id],
            )
            .expect("insert duplicate chat");
    }

    let error = database
        .repository()
        .get_messages("同名", 100, None, None, None, "older")
        .expect_err("duplicate names must be ambiguous");
    assert!(matches!(&error, ReaderError::AmbiguousChat(_)));
    assert!(error.to_string().contains("uDup1"));
    assert!(error.to_string().contains("uDup2"));
}

#[test]
fn keyset_pagination_handles_equal_timestamps_in_both_directions() {
    let database = TestDatabase::new();
    database
        .writer
        .execute("INSERT INTO _groupChat VALUES ('cPage', '分頁')", &[])
        .expect("insert pagination group");
    database
        .writer
        .execute("INSERT INTO _chat VALUES ('cPage', 2, NULL, 1, 0)", &[])
        .expect("insert pagination chat");
    for (id, text) in [
        ("p1", "一"),
        ("p2", "二"),
        ("p3", "三"),
        ("p4", "四"),
        ("p5", "五"),
    ] {
        database.insert_message(id, "cPage", "uBob", 1_797_764_000_000, text);
    }
    let repository = database.repository();

    let first = repository
        .get_messages("cPage", 2, None, None, None, "older")
        .expect("first older page");
    assert_eq!(message_ids(&first), ["p4", "p5"]);
    assert_eq!(first["hasMore"], true);
    let second = repository
        .get_messages(
            "cPage",
            2,
            None,
            None,
            first["nextCursor"].as_str(),
            "older",
        )
        .expect("second older page");
    assert_eq!(message_ids(&second), ["p2", "p3"]);
    let third = repository
        .get_messages(
            "cPage",
            2,
            None,
            None,
            second["nextCursor"].as_str(),
            "older",
        )
        .expect("last older page");
    assert_eq!(message_ids(&third), ["p1"]);
    assert_eq!(third["hasMore"], false);
    assert!(third["nextCursor"].is_null());

    let forward = repository
        .get_messages("cPage", 2, None, None, None, "newer")
        .expect("first newer page");
    assert_eq!(message_ids(&forward), ["p1", "p2"]);
    let forward2 = repository
        .get_messages(
            "cPage",
            2,
            None,
            None,
            forward["nextCursor"].as_str(),
            "newer",
        )
        .expect("second newer page");
    assert_eq!(message_ids(&forward2), ["p3", "p4"]);
    let forward3 = repository
        .get_messages(
            "cPage",
            2,
            None,
            None,
            forward2["nextCursor"].as_str(),
            "newer",
        )
        .expect("last newer page");
    assert_eq!(message_ids(&forward3), ["p5"]);
    assert_eq!(forward3["hasMore"], false);
}

#[test]
fn exact_chat_resolution_is_not_limited_by_fuzzy_candidate_cap() {
    let database = TestDatabase::new();
    for (chat_id, updated_ms) in [("uDup1", 750_i64), ("uDup2", 0_i64)] {
        database
            .writer
            .execute(
                "INSERT INTO _contact (_mid, _displayName) VALUES (?1, '同名')",
                walletkit_sqlite::params![chat_id],
            )
            .expect("insert exact-name contact");
        database
            .writer
            .execute(
                "INSERT INTO _chat VALUES (?1, 0, NULL, ?2, 0)",
                walletkit_sqlite::params![chat_id, updated_ms],
            )
            .expect("insert exact-name chat");
    }

    let transaction = database
        .writer
        .transaction()
        .expect("begin fuzzy fixture transaction");
    for index in 0..501_i64 {
        let chat_id = format!("uFuzz{index}");
        transaction
            .execute(
                "INSERT INTO _contact (_mid, _displayName) VALUES (?1, '同名-fuzz')",
                walletkit_sqlite::params![chat_id.as_str()],
            )
            .expect("insert fuzzy contact");
        transaction
            .execute(
                "INSERT INTO _chat VALUES (?1, 0, NULL, ?2, 0)",
                walletkit_sqlite::params![chat_id.as_str(), 1_000_i64 - index],
            )
            .expect("insert fuzzy chat");
    }
    transaction.commit().expect("commit fuzzy fixture");

    let error = database
        .repository()
        .get_messages("同名", 100, None, None, None, "older")
        .expect_err("both exact duplicate names must be returned");
    assert!(matches!(&error, ReaderError::AmbiguousChat(_)));
    assert!(error.to_string().contains("uDup1"));
    assert!(error.to_string().contains("uDup2"));
}

#[test]
fn search_index_and_time_order_differ_for_out_of_order_backfill() {
    let database = TestDatabase::new();
    database.insert_message("mNewEvent", "cTeam", "uBob", database.now_ms, "同步測試");
    database.insert_message(
        "mLaterInsert",
        "cTeam",
        "uBob",
        database.now_ms - 86_400_000,
        "同步測試",
    );
    let repository = database.repository();

    let indexed = repository
        .search_messages("同步測試", 1, None, None, None, "index")
        .expect("insertion-order search");
    let chronological = repository
        .search_messages("同步測試", 1, None, None, None, "time")
        .expect("event-time search");

    assert_eq!(indexed["order"], "index");
    assert_eq!(message_ids(&indexed), ["mLaterInsert"]);
    assert_eq!(chronological["order"], "time");
    assert_eq!(message_ids(&chronological), ["mNewEvent"]);
}

#[test]
fn malicious_key_is_rejected_before_sqlite_can_attach_a_database() {
    let database = TestDatabase::new();
    let attach_target = database
        .database_path
        .with_file_name("injected-attach.sqlite");
    let malicious_key = format!(
        "'; ATTACH DATABASE '{}' AS injected; --",
        attach_target.to_string_lossy()
    );
    let repository =
        line_reader_rs::reader::LineRepository::new(database.settings.clone(), malicious_key);

    let error = repository
        .status(false)
        .expect_err("a non-hex key must fail validation");
    assert_eq!(
        error.to_string(),
        "LINE database key must be 32 or 64 hexadecimal characters"
    );
    assert!(
        !attach_target.exists(),
        "key validation must happen before SQLite can execute ATTACH"
    );
}

#[test]
fn keyset_pagination_walks_null_timestamps_in_both_directions() {
    let database = TestDatabase::new();
    database
        .writer
        .execute("INSERT INTO _chat VALUES ('cNull', 2, NULL, 1, 0)", &[])
        .expect("insert NULL-timestamp chat");
    database.insert_message("n1", "cNull", "uBob", 1_797_764_000_000, "非空時間");
    for (id, text) in [("n2", "空時間二"), ("n3", "空時間三")] {
        database
            .writer
            .execute(
                "INSERT INTO _message VALUES (?1, 'cNull', 'uBob', NULL, ?2, 0, NULL, NULL)",
                walletkit_sqlite::params![id, text],
            )
            .expect("insert NULL-timestamp message");
    }
    let repository = database.repository();

    let walk = |direction: &str| {
        let mut cursor: Option<String> = None;
        let mut ids = Vec::new();
        let mut cursors = Vec::new();
        for page_index in 0..3 {
            let page = repository
                .get_messages("cNull", 1, None, None, cursor.as_deref(), direction)
                .unwrap_or_else(|error| {
                    panic!("{direction} page {} failed: {error}", page_index + 1)
                });
            assert_eq!(page["count"], 1);
            assert_eq!(page["hasMore"], page_index < 2);
            ids.extend(message_ids(&page).into_iter().map(str::to_owned));
            if page_index < 2 {
                let next_cursor = page["nextCursor"]
                    .as_str()
                    .expect("intermediate page cursor")
                    .to_owned();
                cursors.push(next_cursor.clone());
                cursor = Some(next_cursor);
            } else {
                assert!(page["nextCursor"].is_null());
                cursor = None;
            }
        }
        (ids, cursors)
    };

    let (older_ids, older_cursors) = walk("older");
    assert_eq!(older_ids, ["n1", "n3", "n2"].map(str::to_owned));
    assert_eq!(older_cursors.len(), 2);
    assert!(
        older_cursors[1].starts_with("older:null:"),
        "older pagination must encode the NULL timestamp explicitly: {}",
        older_cursors[1]
    );

    let (newer_ids, newer_cursors) = walk("newer");
    assert_eq!(newer_ids, ["n2", "n3", "n1"].map(str::to_owned));
    assert_eq!(newer_cursors.len(), 2);
    assert!(
        newer_cursors
            .iter()
            .all(|cursor| cursor.starts_with("newer:null:")),
        "newer pagination must use :null: through the NULL/non-NULL boundary: {newer_cursors:?}"
    );
}

#[test]
fn wrong_valid_format_key_fails_fast_with_actionable_decrypt_hint() {
    let database = TestDatabase::new();
    let repository = line_reader_rs::reader::LineRepository::new(
        database.settings.clone(),
        "fedcba9876543210fedcba9876543210".to_owned(),
    );

    let error = repository
        .status(false)
        .expect_err("a different valid-format key must not decrypt the fixture");
    let ReaderError::Actionable { message, hint } = &error else {
        panic!("decrypt failure must be immediately actionable, got {error:?}");
    };
    assert_eq!(
        message,
        "Could not decrypt LINE snapshot; verify the database key"
    );
    assert!(
        hint.contains("line-reader setup"),
        "unexpected hint: {hint}"
    );
    // Actionable is deliberately not Retryable, so open_snapshot returns on
    // the first decrypt failure instead of sleeping through twenty retries.
}

#[test]
fn repository_session_reuses_refreshes_and_releases_snapshots() {
    let database = TestDatabase::new();
    let repository = database.repository();
    repository
        .start_session()
        .expect("start repository session");

    let initial = repository
        .search_messages("會話", 50, None, None, None, "index")
        .expect("initial session search");
    assert_eq!(initial["count"], 0);
    let chats = repository
        .list_chats(20, Some("產品"))
        .expect("another query in the same session");
    assert_eq!(chats["count"], 1);
    assert_eq!(chats["items"][0]["chatId"], "cTeam");

    database.insert_message("mSession1", "cTeam", "uBob", database.now_ms, "會話一");
    let cached = repository
        .search_messages("會話", 50, None, None, None, "index")
        .expect("same-session search must use the old snapshot");
    assert_eq!(cached["count"], 0);
    let cached_invoice = repository
        .search_messages("發票", 50, Some("Alice"), None, None, "index")
        .expect("multiple queries must share a working session");
    assert_eq!(message_ids(&cached_invoice), ["m1"]);

    repository
        .refresh_session()
        .expect("refresh session snapshot");
    let refreshed = repository
        .search_messages("會話", 50, None, None, None, "index")
        .expect("refreshed session search");
    assert_eq!(refreshed["count"], 1);
    assert_eq!(message_ids(&refreshed), ["mSession1"]);

    repository.end_session();
    database.insert_message(
        "mSession2",
        "cTeam",
        "uBob",
        database.now_ms + 1_000,
        "會話二",
    );
    let fresh = repository
        .search_messages("會話", 50, None, None, None, "index")
        .expect("post-session query must use a fresh snapshot");
    assert_eq!(fresh["count"], 2);
    assert_eq!(message_ids(&fresh), ["mSession2", "mSession1"]);
}

#[test]
fn names_come_from_profile_json_and_square_tables_in_every_command() {
    let database = TestDatabase::new();
    let now = database.now_ms;
    database
        .writer
        .execute_batch(&format!(
            r#"INSERT INTO _contact (_mid, _displayName, _targetProfileDetail, _friendDetail) VALUES
                 ('uProfile', NULL, '{{"profileName":"新版名字"}}', '{{"user":{{"overriddenName":""}}}}'),
                 ('uAlias', '舊名', '{{"profileName":"本名"}}', '{{"user":{{"overriddenName":"我的暱稱"}}}}'),
                 ('uRenamed', '舊名', '{{"profileName":"改過的名字"}}', ''),
                 ('uLegacy', '只有舊欄位', '', ''),
                 ('uNameless', NULL, '{{"pictureStatus":"x"}}', '');
               INSERT INTO _squareChat VALUES ('mSquare', '社群聊天室');
               INSERT INTO _squareMember VALUES ('pMember', '社群成員');
               INSERT INTO _squareBot VALUES ('vBot', '社群機器人');
               INSERT INTO _chat VALUES
                 ('uProfile', 0, NULL, {now}, 0), ('mSquare', 4, NULL, {now}, 0);"#
        ))
        .expect("insert synthetic names");
    let expected = [
        ("uProfile", "新版名字"),
        ("uAlias", "我的暱稱"),
        ("uRenamed", "改過的名字"),
        ("uLegacy", "只有舊欄位"),
        ("uMe", "Me"),
        ("pMember", "社群成員"),
        ("vBot", "社群機器人"),
        ("uNameless", "uNameless"),
        ("uUnknown", "uUnknown"),
    ];
    for (index, (sender, _)) in expected.iter().enumerate() {
        database.insert_message(
            &format!("n{index}"),
            "mSquare",
            sender,
            now - 1_000 + index as i64,
            "名稱測試",
        );
    }

    let repository = database.repository();
    let payloads = [
        repository
            .get_messages("社群聊天室", 100, None, None, None, "older")
            .expect("read by square chat name"),
        repository
            .search_messages("名稱測試", 100, None, None, None, "time")
            .expect("search"),
        repository.recent_activity(5, 100).expect("recent"),
    ];
    for payload in &payloads {
        let items = payload["items"].as_array().expect("items");
        for (sender_id, name) in expected {
            let item = items
                .iter()
                .find(|item| item["senderId"] == sender_id && item["chatId"] == "mSquare")
                .expect("message keeps its sender ID");
            assert_eq!(item["sender"], name);
            assert_eq!(item["chat"], "社群聊天室");
        }
    }

    for (query, chat_id) in [("新版", "uProfile"), ("社群", "mSquare")] {
        let chats = repository
            .list_chats(20, Some(query))
            .expect("filter chats");
        assert_eq!(chats["count"], 1);
        assert_eq!(chats["items"][0]["chatId"], chat_id);
    }
}

#[test]
fn image_message_reports_availability_and_extracts_original_or_thumbnail() {
    let database = TestDatabase::new();
    let media_dir = tempfile::tempdir().expect("synthetic media dir");
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&128u32.to_be_bytes());
    png.extend_from_slice(&64u32.to_be_bytes());
    png.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);

    let thumb_path = media_dir.path().join("thumb.png");
    let raw_path = media_dir.path().join("raw.png");
    std::fs::write(&thumb_path, &png).expect("write thumb");
    std::fs::write(&raw_path, &png).expect("write raw");

    let info = serde_json::json!({
        "thumbPath": thumb_path.to_str().unwrap(),
        "rawImgPath": raw_path.to_str().unwrap(),
    })
    .to_string();
    database.insert_image_message("mImg1", "uAlice", "uAlice", database.now_ms - 10_000, &info);
    database.insert_image_message(
        "mImgMissing",
        "uAlice",
        "uAlice",
        database.now_ms - 5_000,
        "{}",
    );

    let repository = database.repository();
    let read = repository
        .get_messages("uAlice", 10, None, None, None, "older")
        .expect("read chat with images");
    let items = read["items"].as_array().expect("items");
    let img1 = items
        .iter()
        .find(|item| item["messageId"] == "mImg1")
        .expect("mImg1");
    assert_eq!(img1["image"]["available"], true);
    assert_eq!(img1["image"]["kind"], "original");

    let missing = items
        .iter()
        .find(|item| item["messageId"] == "mImgMissing")
        .expect("mImgMissing");
    assert_eq!(missing["image"]["available"], false);
    assert!(missing["image"]["kind"].is_null());

    let out_file = media_dir.path().join("out.png");
    let extracted = repository
        .extract_image("mImg1", Some(&out_file), false)
        .expect("extract original");
    assert_eq!(extracted["ok"], true);
    assert_eq!(extracted["kind"], "original");
    assert_eq!(extracted["source"], "rawImgPath");
    assert_eq!(extracted["format"], "png");
    assert_eq!(extracted["width"], 128);
    assert_eq!(extracted["height"], 64);
    assert_eq!(extracted["temporary"], false);
    assert_eq!(std::fs::read(&out_file).expect("read out"), png);

    let thumb_out = media_dir.path().join("thumb_out.png");
    let extracted_thumb = repository
        .extract_image("mImg1", Some(&thumb_out), true)
        .expect("extract thumb");
    assert_eq!(extracted_thumb["kind"], "thumbnail");
    assert_eq!(extracted_thumb["source"], "thumbPath");

    let missing_err = repository
        .extract_image("mImgMissing", None, false)
        .expect_err("missing image must error");
    assert!(missing_err.to_string().contains("No cached image file"));

    let text_err = repository
        .extract_image("m1", None, false)
        .expect_err("text message must error");
    assert!(text_err.to_string().contains("not an image"));
}
