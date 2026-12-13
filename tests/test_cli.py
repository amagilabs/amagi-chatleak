import json
import sys

import pytest

from amagi_chatleak import __version__
from amagi_chatleak.cli import main
from amagi_chatleak.sources import discover
from helpers import fake, jsonl_line


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.setenv("APPDATA", str(h / "AppData" / "Roaming"))
    return h


def _write(p, lines):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def test_exit_0_clean(tmp_path, capsys):
    _write(tmp_path / "a.jsonl", [jsonl_line("hello")])
    assert main(["--path", str(tmp_path)]) == 0
    assert "clean" in capsys.readouterr().out


def test_exit_1_findings_and_masked_output(tmp_path, capsys):
    tok = fake("github-token", 1)
    _write(tmp_path / "a.jsonl", [jsonl_line("k " + tok)])
    assert main(["--path", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert tok not in out
    assert tok[:4] + "..." + tok[-2:] in out
    assert "line 1" in out and "github-token" in out and "Rotate" in out


def test_exit_2_missing_path(tmp_path, capsys):
    assert main(["--path", str(tmp_path / "nope")]) == 2


def test_exit_2_empty_dir(tmp_path):
    assert main(["--path", str(tmp_path)]) == 2


def test_exit_2_bad_usage():
    with pytest.raises(SystemExit) as e:
        main(["--bogus"])
    assert e.value.code == 2


def test_positional_path(tmp_path):
    _write(tmp_path / "a.jsonl", [jsonl_line(fake("openai-key", 1))])
    assert main([str(tmp_path)]) == 1


def test_json_output_masked(tmp_path, capsys):
    toks = [fake("anthropic-key", 1), fake("stripe-key", 2)]
    _write(tmp_path / "s.jsonl", [jsonl_line(t) for t in toks])
    assert main(["--path", str(tmp_path), "--json"]) == 1
    raw = capsys.readouterr().out
    for t in toks:
        assert t not in raw
    data = json.loads(raw)
    assert data["version"] == __version__
    assert [f["line"] for f in data["findings"]] == [1, 2]
    assert {f["type"] for f in data["findings"]} == {"anthropic-key", "stripe-key"}
    assert all("secret" not in f for f in data["findings"])


def test_no_full_secret_for_any_pattern_in_text_or_json(tmp_path, capsys):
    from helpers import KINDS, embed
    secrets = []
    lines = []
    for i, k in enumerate(KINDS):
        s = fake(k, 40 + i)
        secrets.append(s)
        lines.append(jsonl_line(embed(k, s)))
    _write(tmp_path / "all.jsonl", lines)
    for flags in ([], ["--json"], ["-q"]):
        main(["--path", str(tmp_path)] + flags)
        out = capsys.readouterr()
        for s in secrets:
            assert s not in out.out and s not in out.err
            if "\n" in s:
                assert s.split("\n")[1] not in out.out


def test_no_entropy_flag(tmp_path):
    low = "sk" + "-" + "abcd" * 12
    _write(tmp_path / "a.jsonl", [jsonl_line(low)])
    assert main(["--path", str(tmp_path)]) == 0
    assert main(["--path", str(tmp_path), "--no-entropy"]) == 1


def test_min_entropy_flag(tmp_path):
    low = "sk" + "-" + "abcd" * 12
    _write(tmp_path / "a.jsonl", [jsonl_line(low)])
    assert main(["--path", str(tmp_path), "--min-entropy", "1.0"]) == 1


def test_exclude(tmp_path):
    _write(tmp_path / "keep" / "a.jsonl", [jsonl_line("clean")])
    _write(tmp_path / "skip" / "b.jsonl", [jsonl_line(fake("github-token", 1))])
    assert main(["--path", str(tmp_path)]) == 1
    assert main(["--path", str(tmp_path), "--exclude", "skip"]) == 0
    assert main(["--path", str(tmp_path), "--exclude", "b.jsonl"]) == 0


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_sqlite_via_cli(tmp_path, capsys):
    import sqlite3
    db = tmp_path / "ws" / "state.vscdb"
    db.parent.mkdir()
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE ItemTable (key TEXT, value TEXT)")
    tok = fake("google-api-key", 1)
    con.execute("INSERT INTO ItemTable VALUES ('chat', ?)", ("use " + tok,))
    con.commit()
    con.close()
    assert main(["--path", str(db)]) == 1
    out = capsys.readouterr().out
    assert tok not in out and "ItemTable/chat" in out


# --- discovery with a fake HOME -------------------------------------------

def test_discovery_finds_agent_dirs(home, capsys):
    _write(home / ".claude" / "projects" / "proj" / "s1.jsonl", [jsonl_line(fake("github-token", 1))])
    _write(home / ".codex" / "sessions" / "2026" / "r.jsonl", [jsonl_line("hi")])
    found = discover()
    assert home / ".claude" / "projects" in found
    assert home / ".codex" / "sessions" in found
    assert main([]) == 1
    out = capsys.readouterr().out
    assert "s1.jsonl" in out and str(home) in out


def test_discovery_cursor_workspace_storage(home):
    if sys.platform.startswith("win"):
        ws = home / "AppData" / "Roaming" / "Cursor" / "User" / "workspaceStorage"
    elif sys.platform == "darwin":
        ws = home / "Library" / "Application Support" / "Cursor" / "User" / "workspaceStorage"
    else:
        ws = home / ".config" / "Cursor" / "User" / "workspaceStorage"
    ws.mkdir(parents=True)
    assert ws in discover()


def test_list_sources_prints_only_existing(home, capsys):
    (home / ".claude" / "projects").mkdir(parents=True)
    assert main(["--list-sources"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines == [str(home / ".claude" / "projects")]


def test_list_sources_empty_home(home, capsys):
    assert main(["--list-sources"]) == 0
    assert capsys.readouterr().out == ""


def test_no_sources_exit_2(home):
    assert main([]) == 2


def test_discovery_does_not_read_other_home_dirs(home, capsys):
    _write(home / "Documents" / "notes.jsonl", [jsonl_line(fake("github-token", 1))])
    (home / ".claude" / "projects").mkdir(parents=True)
    assert main([]) == 0
    assert fake("github-token", 1) not in capsys.readouterr().out
