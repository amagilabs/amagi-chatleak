# amagi-chatleak

Find the API keys, tokens and passwords sitting in your AI coding agent's chat history. amagi-chatleak scans Claude Code, Cursor/VS Code and Codex histories on your machine and tells you the file, the session and the line, with every secret masked.

![amagi-chatleak scanning synthetic Claude Code, Codex and Cursor histories, then redacting one file](https://raw.githubusercontent.com/amagilabs/amagi-chatleak/main/assets/demo.gif)

If you ever ran `cat .env`, `printenv` or `aws configure list` inside an agent session, or pasted a connection string to ask for help, that value is now in a plain-text history file. Those files get backed up, synced and attached to bug reports. gitleaks and trufflehog are good scanners, but they don't know where agent histories live or how their JSONL is laid out. amagi-chatleak knows both, so one command covers all three agents. It is for developers who use agents, and for anyone who has to answer "did our keys end up in a chat log?"

## Install

```
pipx install amagi-chatleak
```

Python 3.9 or newer, no dependencies, no network. It only reads the locations you give it or the known history folders below.

Not on PyPI yet. Until the first release, run `pip install .` from a clone.

## Usage

With no arguments it checks the default history locations for your user. `--list-sources` prints which of them exist on this machine and exits.

| Agent | Where it looks |
|---|---|
| Claude Code | `~/.claude/projects/**/*.jsonl` |
| Codex | `~/.codex/sessions/**` and `~/.codex/history.jsonl` |
| Cursor and VS Code | `workspaceStorage` and `globalStorage/state.vscdb` under the editor's `User` folder, plus `~/.cursor/chats` |

The examples below use made-up histories from `python scripts/make_examples.py`. Every key in them is random text wearing a real key's prefix.

### Scan

```
$ amagi-chatleak --path .
.claude\projects\-home-dev-shop-api\7f3c9a10-5b2e-4c1d-9a6f-0d8e1b2c3a4d.jsonl
  line 3     github-token     ghp_...8g (len 40)  session 7f3c9a10-5b2e-4c1d-9a6f-0d8e1b2c3a4d
  line 3     stripe-key       sk_l...kB (len 32)  session 7f3c9a10-5b2e-4c1d-9a6f-0d8e1b2c3a4d
  line 5     db-url-password  **** (len 14)  session 7f3c9a10-5b2e-4c1d-9a6f-0d8e1b2c3a4d
.codex\sessions\2026\12\rollout-2026-12-01.jsonl
  line 3     aws-access-key   AKIA...78 (len 20)  session c0dex-5e55-1001
  line 3     aws-secret-key   GTd7...XM (len 40)  session c0dex-5e55-1001
  line 4     private-key      [key block] (len 329)  session c0dex-5e55-1001
Cursor\User\workspaceStorage\3a9f1c2e5d\state.vscdb
  line 1     anthropic-key    sk-a...Si (len 73)  at ItemTable/workbench.panel.aichat.view.aichat.chatdata  session 3a9f1c2e5d
7 finding(s) in 3 file(s), 4 file(s) scanned
Rotate any key listed here: removing it from the history does not revoke it.
```

Secrets are never printed in full, in text or JSON. Keys of 16 characters or more show the first 4 and last 2; shorter ones show only their length. For a SQLite store, "line" is the row number and `at` names the table and key.

Exit codes: `0` clean, `1` findings, `2` usage error or nothing to scan. Run it in a pre-backup script or CI job and let the exit code decide.

### JSON

`--json` prints the same findings, masked, for scripts:

```
$ amagi-chatleak --path .codex --json
{
  "version": "0.1.0",
  "files_scanned": 1,
  "findings": [
    {
      "path": ".codex\\sessions\\2026\\12\\rollout-2026-12-01.jsonl",
      "line": 3,
      "session": "c0dex-5e55-1001",
      "type": "aws-access-key",
      "masked": "AKIA...78 (len 20)",
      "length": 20
    },
    ...
```

### Redact

```
$ amagi-chatleak --path .claude --redact
redacted 3 secret(s) in .claude\projects\-home-dev-shop-api\7f3c9a10-5b2e-4c1d-9a6f-0d8e1b2c3a4d.jsonl
  backup (still contains the originals, delete it when done): .claude\projects\-home-dev-shop-api\7f3c9a10-5b2e-4c1d-9a6f-0d8e1b2c3a4d.jsonl.bak-chatleak-20261213-132503
redaction verified: re-scan is clean, 2 file(s) scanned
Rotate the exposed keys: redaction does not revoke them.
```

Nothing is rewritten unless you pass `--redact`. For each file with findings it copies the original to `<file>.bak-chatleak-<timestamp>`, replaces each secret with `[REDACTED:<type>]`, checks that every JSONL line is still valid JSON, then re-scans. If anything fails it restores the original. Redaction does not revoke a key. Rotate every key it found. The backup keeps the original secrets, so delete it once you are happy with the result.

SQLite stores (Cursor and VS Code `state.vscdb`) are scanned read-only and are never modified, even with `--redact`. The editor may have the file open, and a partial rewrite could corrupt your chat history. Close the editor and clear those chats from inside it.

### Tuning

| Flag | What it does |
|---|---|
| `--path PATH` | File or directory to scan. Repeatable. A bare `PATH` argument works too. |
| `--exclude GLOB` | Skip files or folders matching the glob. Repeatable. |
| `--min-entropy BITS` | Drop matches below this Shannon entropy (default 3.0). |
| `--no-entropy` | Turn the entropy guard off. |
| `-q` | Print only the summary line. |
| `--version` | Print the version. |

Placeholders are skipped on purpose: `example`, `xxxx`, `your_key`, `***`, `${VAR}`, `changeme`, `[REDACTED...]`, and strings made of two or three repeated characters.

## What it finds

AWS access key IDs and secret keys, GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Stripe live keys (`sk_live_`, `rk_live_`), OpenAI keys (`sk-`, `sk-proj-`), Anthropic keys (`sk-ant-`), Slack tokens (`xox*`), Google API keys (`AIza`), JWTs, PEM private key blocks, passwords inside database URLs (postgres, mysql, mongodb, redis, amqp), and `password=` style assignments.

JSONL files are parsed, so a key inside a tool result or a nested JSON string is found, and the line number points at the right line. The session comes from the `sessionId` field (or the Codex `session_meta` id), falling back to the file name.

## Use it from Claude Code

[`.claude/skills/amagi-chatleak/SKILL.md`](.claude/skills/amagi-chatleak/SKILL.md) tells Claude Code when to run the scan, how to read masked results, and not to open or print the history files themselves. Copy the folder into your project's `.claude/skills/` or into `~/.claude/skills/`.

## Limits

- The patterns are heuristic. Expect some false positives and some misses, especially for `password=` values and secrets without a recognizable prefix.
- Only Claude Code, Codex, and Cursor/VS Code chat stores are covered. Other agents (Windsurf, Aider, Copilot CLI and the rest) are not, though you can point `--path` at their folders and it will scan any `.jsonl`, `.json`, `.txt`, `.md` or `.log` file as text.
- Encrypted or compressed stores are not read.
- A SQLite store held open by its editor may be locked. It is reported as a warning and skipped.
- Cursor and VS Code folder locations differ by version and OS. Run `--list-sources` to see what was found, and pass `--path` for anything else.
- Secrets in file names, JSON keys or binary blobs are not checked.
- A clean result is not proof that no secret is present.

## If this saved you time

A star helps other people find it. If it missed a key or flagged something harmless, open an [issue](https://github.com/amagilabs/amagi-chatleak/issues) with a made-up sample line that shows it. Never paste a real secret.

## More from AmagiLabs

[github.com/amagilabs](https://github.com/amagilabs) has the other small open source tools from the same lab. For documents, see [amagi-docleak](https://github.com/amagilabs/amagi-docleak), which finds tracked changes, hidden text and fake redactions in Word, Excel, PowerPoint and PDF files before you send them.

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2026 Amagisolutionsgroup, Inc. (AmagiLabs)
