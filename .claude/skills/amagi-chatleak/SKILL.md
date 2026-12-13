---
name: amagi-chatleak
description: Scan local AI-agent chat histories (Claude Code ~/.claude/projects, Codex ~/.codex/sessions, Cursor and VS Code chat stores) for leaked API keys, tokens, passwords, private keys and database URLs. Reports file, session and line with the secret masked, exits 1 on findings, and can redact text/JSONL files in place with a backup. Use when asked whether keys ended up in chat logs, to audit agent history before backup or sharing, or to clean exposed secrets from transcripts.
---

# amagi-chatleak

A stdlib-only CLI that reads agent history files (JSONL, JSON, text, and SQLite `state.vscdb`
read-only) and reports secrets matched by a gitleaks-style pattern pack plus an entropy guard.
No network. It only reads the paths it is given or the known history folders.

## When to use this skill

- The user asks if API keys, tokens or passwords are in their Claude Code, Cursor or Codex history.
- Before backing up, syncing, zipping or sharing agent history or a bug-report bundle.
- After the user pasted `.env`, `printenv` output or a connection string into a session.

## How to use it

Install once: `pipx install amagi-chatleak` (or `pip install -e .` from this repo).

```bash
amagi-chatleak --list-sources                 # which history locations exist here
amagi-chatleak                                # scan the discovered locations
amagi-chatleak --path ~/.claude/projects      # scan a specific folder or file
amagi-chatleak --json > report.json           # masked JSON report
amagi-chatleak -q                             # summary line only
amagi-chatleak --exclude "*scratch*"          # skip matching files
amagi-chatleak --min-entropy 3.5              # fewer false positives
amagi-chatleak --path ./sessions --redact     # rewrite text/JSONL files, backup first
```

Exit codes: 0 clean, 1 findings, 2 usage error or nothing to scan.

## Rules for the agent

- Never open, cat, grep or print the history files yourself to look for secrets. Run the tool and
  read its masked output. Never ask for or repeat a full secret.
- Only run `--redact` when the user asks for it. It writes a `<file>.bak-chatleak-<timestamp>`
  backup that still holds the original secrets: tell the user to delete it when satisfied.
- Redaction does not revoke anything. Always tell the user to rotate every exposed key.
- SQLite stores (Cursor/VS Code `state.vscdb`) are scanned read-only and never modified. For
  those, tell the user to close the editor and clear the chats inside it.
- Report what was scanned and what was not. A clean result is not proof of safety.

## Limits

- Heuristic regexes: some false positives and misses, especially `password=` values.
- Covers Claude Code, Codex and Cursor/VS Code only. Other agents need `--path`.
- Encrypted or compressed stores are not read; locked SQLite files are skipped with a warning.
