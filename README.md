# line-reader

A read-only CLI that lets an AI agent query the user's own LINE Desktop chats on macOS. Output is JSON.

It reads a temporary copy of the LINE database and only sees messages already synced to this Mac. It cannot send messages, mark them as read, or delete them.

## Which file to read

| Task | File |
|---|---|
| Install and first run | This file |
| Query chats | [skills/line-reader/SKILL.md](skills/line-reader/SKILL.md) |
| Change the code | [AGENTS.md](AGENTS.md) |

## Get started

Agents: follow these steps in order.

### 1. Check whether it is installed

```bash
line-reader --version
```

If this prints a version, skip to step 3.

### 2. Install

Requires macOS, LINE Desktop, Rust, and the Xcode Command Line Tools. Check the last two with `cargo --version` and `xcode-select -p`. If either is missing, ask the user before installing it.

If the repository is already on this Mac, skip the clone and run the last command inside it.

```bash
git clone https://github.com/sheng0122/line-reader.git
cd line-reader
cargo install --locked --path . --root "$HOME/.local"
```

If `line-reader` is still not found, use `~/.local/bin/line-reader` in every command below.

### 3. Check access

```bash
line-reader doctor
```

This does not read message content.

| Result | Next step |
|---|---|
| `"ok": true` | Go to step 5. |
| `LINE key unavailable` | Go to step 4. |
| Any other error | Follow its `hint`. If macOS blocked access, ask the user to give the terminal app Full Disk Access. |

### 4. Ask the user to run setup

Do not run this yourself. It needs the user at the keyboard. Send them this:

> Please make sure LINE Desktop is logged in and your chats have loaded. Then run `~/.local/bin/line-reader setup` in your own terminal and follow the prompts. It closes LINE, then asks you to log in again with a QR code, so have your phone ready. It may log you out of LINE Desktop.
>
> When I look up messages for you, their content may reach my model provider.

Setup saves the database key in the macOS Keychain, so it is normally needed only once. When the user says it is done, repeat step 3.

### 5. Start querying

Read [SKILL.md](skills/line-reader/SKILL.md) first. It has the rules, commands, and output format. Then run what the user's request needs.

To make this available in later sessions, offer to copy `skills/line-reader` into your skills folder. Ask before changing the user's agent settings.
