fn main() {
    if let Err(error) = line_reader_rs::cli::run() {
        eprintln!(
            "{}",
            serde_json::json!({"ok": false, "error": error.to_string(), "hint": error.hint()})
        );
        std::process::exit(2);
    }
}
