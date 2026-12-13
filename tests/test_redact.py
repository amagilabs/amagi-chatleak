import json
import sqlite3

from amagi_chatleak.cli import main
from helpers import fake, jsonl_line


def _setup(tmp_path):
    tok, pw = fake("github-token", 1), fake("db-url-password", 2)
    key = fake("private-key", 3)
    f = tmp_path / "sess.jsonl"
    lines = [jsonl_line("start"), jsonl_line("use " + tok + " and postgres://u:" + pw + "@h/db"),
             json.dumps({"sessionId": "x", "out": key}), jsonl_line("end")]
    f.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return f, lines, [tok, pw, key]


def test_scan_without_redact_never_modifies(tmp_path):
    f, lines, _ = _setup(tmp_path)
    before = f.read_bytes()
    main(["--path", str(tmp_path)])
    assert f.read_bytes() == before
    assert [p.name for p in tmp_path.iterdir()] == ["sess.jsonl"]


def test_redact_backup_replace_verify(tmp_path, capsys):
    f, lines, secrets = _setup(tmp_path)
    original = f.read_bytes()
    assert main(["--path", str(tmp_path), "--redact"]) == 0
    out = capsys.readouterr().out
    baks = list(tmp_path.glob("sess.jsonl.bak-chatleak-*"))
    assert len(baks) == 1 and baks[0].read_bytes() == original
    new = f.read_text(encoding="utf-8")
    for s in secrets:
        assert s not in new and s not in out
    assert "[REDACTED:github-token]" in new and "[REDACTED:db-url-password]" in new
    assert "[REDACTED:private-key]" in new
    assert "verified" in out and "Rotate" in out
    # file still valid JSONL, same line count, untouched lines identical
    new_lines = new.splitlines()
    assert len(new_lines) == 4
    for l in new_lines:
        json.loads(l)
    assert new_lines[0] == lines[0] and new_lines[3] == lines[3]


def test_redact_then_scan_clean(tmp_path):
    f, _, _ = _setup(tmp_path)
    # ignore the backup file, which intentionally keeps the originals
    main(["--path", str(f), "--redact"])
    assert main(["--path", str(f)]) == 0


def test_redact_leaves_clean_files_alone(tmp_path):
    f = tmp_path / "ok.jsonl"
    f.write_text(jsonl_line("nothing") + "\n")
    assert main(["--path", str(tmp_path), "--redact"]) == 0
    assert list(tmp_path.glob("*.bak-chatleak-*")) == []


def test_redact_preserves_crlf(tmp_path):
    f = tmp_path / "w.jsonl"
    tok = fake("github-token", 5)
    f.write_bytes((jsonl_line(tok) + "\r\n" + jsonl_line("x") + "\r\n").encode())
    main(["--path", str(f), "--redact"])
    data = f.read_bytes()
    assert tok.encode() not in data and data.count(b"\r\n") == 2


def test_redact_sqlite_refused_and_unmodified(tmp_path, capsys):
    db = tmp_path / "state.vscdb"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE ItemTable (key TEXT, value TEXT)")
    tok = fake("github-token", 1)
    con.execute("INSERT INTO ItemTable VALUES ('c', ?)", (tok,))
    con.commit()
    con.close()
    before = db.read_bytes()
    assert main(["--path", str(db), "--redact"]) == 1
    cap = capsys.readouterr()
    assert db.read_bytes() == before
    assert "sqlite" in cap.err and tok not in cap.out + cap.err
    assert list(tmp_path.glob("*.bak-chatleak-*")) == []


def test_redact_json_mode(tmp_path, capsys):
    f, _, secrets = _setup(tmp_path)
    assert main(["--path", str(f), "--redact", "--json"]) == 0
    raw = capsys.readouterr().out
    for s in secrets:
        assert s not in raw
    d = json.loads(raw)
    assert d["findings"] == [] and d["redacted"][0]["backup"]
