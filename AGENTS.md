# Working on line-reader

For people and agents changing the code. To query chats, read [SKILL.md](skills/line-reader/SKILL.md) instead.

## Limits

- Never open the live LINE database with SQLite. Only open the temporary copy.
- Never add features that send, mark as read, delete, or change LINE data.
- Do not add background processes, network services, or an MCP server unless the user asks.
- Do not run `setup` or `store-key`. Only the user runs them.
- Tests use synthetic databases only. Never put real keys, LINE data, or names in code, tests, or logs.

## Code

- `src/cli.rs`: commands, JSON output, shell
- `src/reader.rs`: temporary copy, decryption, queries, name lookup
- `src/image.rs`: on-demand cached image resolution and decryption
- `src/config.rs`: database location, Keychain, key checks
- `src/setup.rs`: guided key setup
- `src/error.rs`: errors and hints

In `setup.rs`, keep the checks that the original LINE app and databases are unchanged, that captured keys are erased, and that an existing legacy database is refused. `--yes` must not skip the QR login confirmation.

## Before you finish

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

If commands, output, or setup change, update `README.md` and `SKILL.md` too.
