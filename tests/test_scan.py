import json
import sqlite3

from amagi_chatleak.scan import scan_file, scan_lines
from helpers import fake, jsonl_line


def test_jsonl_line_numbers_and_session(tmp_path):
    f = tmp_path / "abc-123.jsonl"
    tok = fake("github-token", 1)
    f.write_text("\n".join([
        jsonl_line("hello", session="s-one"),
        jsonl_line("nothing here", session="s-one"),
        jsonl_line("please use " + tok, session="s-one"),
    ]) + "\n", encoding="utf-8")
    res = list(scan_lines(f, 3.0))
    assert len(res) == 1
    assert res[0].line == 3 and res[0].session == "s-one" and res[0].type == "github-token"


def test_session_falls_back_to_filename(tmp_path):
    f = tmp_path / "my-session-uuid.jsonl"
    f.write_text(json.dumps({"text": fake("openai-key", 2)}) + "\n")
    assert list(scan_lines(f, 3.0))[0].session == "my-session-uuid"


def test_codex_session_meta_id(tmp_path):
    f = tmp_path / "rollout.jsonl"
    f.write_text("\n".join([
        json.dumps({"type": "session_meta", "payload": {"id": "codex-id-9"}}),
        json.dumps({"type": "response_item", "payload": {"text": fake("stripe-key", 3)}}),
    ]) + "\n")
    r = list(scan_lines(f, 3.0))
    assert r[0].session == "codex-id-9" and r[0].line == 2


def test_nested_json_string_and_escaped_newlines(tmp_path):
    f = tmp_path / "s.jsonl"
    key = fake("private-key", 5)
    f.write_text(json.dumps({"tool_result": {"stdout": "cat key.pem\n" + key}}) + "\n")
    r = list(scan_lines(f, 3.0))
    assert [x.type for x in r] == ["private-key"]


def test_non_json_line_scanned_raw(tmp_path):
    f = tmp_path / "plain.txt"
    f.write_text("line one\nexport K=" + fake("google-api-key", 4) + "\n")
    r = list(scan_lines(f, 3.0))
    assert r[0].line == 2


def test_duplicate_in_same_line_reported_once(tmp_path):
    f = tmp_path / "d.jsonl"
    t = fake("github-token", 8)
    f.write_text(json.dumps({"a": t, "b": t}) + "\n")
    assert len(list(scan_lines(f, 3.0))) == 1


def test_clean_file_has_no_findings(tmp_path):
    f = tmp_path / "c.jsonl"
    f.write_text(jsonl_line("just chatting about password policy") + "\n")
    assert list(scan_lines(f, 3.0)) == []


def test_finding_public_has_no_secret(tmp_path):
    f = tmp_path / "p.jsonl"
    tok = fake("github-token", 1)
    f.write_text(jsonl_line(tok) + "\n")
    fi = list(scan_lines(f, 3.0))[0]
    assert tok not in json.dumps(fi.public()) and tok not in repr(fi)


def _make_vscdb(path, value, key="aichat.chatdata"):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
    con.execute("INSERT INTO ItemTable VALUES (?, ?)", ("other", "nothing"))
    con.execute("INSERT INTO ItemTable VALUES (?, ?)", (key, value))
    con.commit()
    con.close()


def test_sqlite_store_scanned(tmp_path):
    db = tmp_path / "ws123" / "state.vscdb"
    db.parent.mkdir()
    tok = fake("slack-token", 1)
    _make_vscdb(db, json.dumps({"tabs": [{"bubbles": [{"text": "token " + tok}]}]}))
    r = list(scan_file(db, 3.0))
    assert len(r) == 1
    assert r[0].type == "slack-token" and r[0].session == "ws123"
    assert r[0].location == "ItemTable/aichat.chatdata"


def test_sqlite_scan_is_read_only(tmp_path):
    db = tmp_path / "state.vscdb"
    _make_vscdb(db, fake("github-token", 1))
    before = db.read_bytes()
    list(scan_file(db, 3.0))
    assert db.read_bytes() == before


def test_sqlite_blob_value(tmp_path):
    db = tmp_path / "state.vscdb"
    _make_vscdb(db, ("key " + fake("aws-access-key", 2)).encode())
    assert len(list(scan_file(db, 3.0))) == 1
