"""Scan text/JSONL files and SQLite stores. Findings carry the secret only in memory."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, List, Optional, Tuple

from .patterns import scan_text
from .sources import is_sqlite
from .util import mask


@dataclass
class Finding:
    path: str
    line: int
    session: str
    type: str
    masked: str
    length: int
    location: str = ""
    secret: str = field(default="", repr=False, compare=False)  # never serialized

    def public(self) -> dict:
        d = {"path": self.path, "line": self.line, "session": self.session,
             "type": self.type, "masked": self.masked, "length": self.length}
        if self.location:
            d["location"] = self.location
        return d


def iter_strings(obj: Any, depth: int = 0) -> Iterator[str]:
    """All string values (not keys) inside parsed JSON."""
    if depth > 200:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            yield from iter_strings(v, depth + 1)


def _session_of(obj: Any) -> Optional[str]:
    if isinstance(obj, dict):
        for k in ("sessionId", "session_id"):
            v = obj.get(k)
            if isinstance(v, str) and v:
                return v
        if obj.get("type") == "session_meta" and isinstance(obj.get("payload"), dict):
            v = obj["payload"].get("id")
            if isinstance(v, str) and v:
                return v
    return None


def _make(path: str, line: int, session: str, rule: str, secret: str, location: str = "") -> Finding:
    shown = "[key block] (len %d)" % len(secret) if rule == "private-key" else mask(secret)
    return Finding(path, line, session, rule, shown, len(secret), location, secret)


def scan_lines(path: Path, min_entropy: Optional[float]) -> Iterator[Finding]:
    """Line-oriented scan. JSON lines are parsed and each string value scanned."""
    sess = path.stem
    seen = set()
    with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
        for n, raw in enumerate(f, 1):
            line = raw.strip()
            if not line:
                continue
            texts: List[str]
            obj = None
            if line[0] in "{[":
                try:
                    obj = json.loads(line)
                except ValueError:
                    obj = None
            if obj is not None:
                s = _session_of(obj)
                if s:
                    sess = s
                texts = list(iter_strings(obj))
            else:
                texts = [line]
            for t in texts:
                for h in scan_text(t, min_entropy):
                    key = (n, h.rule, h.secret)
                    if key in seen:
                        continue
                    seen.add(key)
                    yield _make(str(path), n, sess, h.rule, h.secret)
            seen = {k for k in seen if k[0] == n}


def _sqlite_scan_value(v: Any, min_entropy) -> Iterator[Tuple[str, str]]:
    if isinstance(v, bytes):
        v = v.decode("utf-8", "ignore")
    if not isinstance(v, str) or len(v) < 8:
        return
    texts = [v]
    if v[:1] in "{[":
        try:
            texts = list(iter_strings(json.loads(v))) or [v]
        except ValueError:
            pass
    seen = set()
    for t in texts:
        for h in scan_text(t, min_entropy):
            if (h.rule, h.secret) not in seen:
                seen.add((h.rule, h.secret))
                yield h.rule, h.secret


def scan_sqlite(path: Path, min_entropy: Optional[float]) -> Iterator[Finding]:
    """Read-only scan of a SQLite chat store (e.g. Cursor/VS Code state.vscdb)."""
    uri = "file:%s?mode=ro" % path.resolve().as_posix().replace("?", "%3f").replace("#", "%23")
    con = sqlite3.connect(uri, uri=True)
    con.text_factory = bytes
    try:
        tables = [r[0].decode("utf-8", "replace") for r in
                  con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        session = path.parent.name if path.parent.name else path.stem
        for t in tables:
            cur = con.execute('SELECT * FROM "%s"' % t.replace('"', '""'))
            for i, row in enumerate(cur, 1):
                key = ""
                if row and isinstance(row[0], bytes):
                    key = row[0].decode("utf-8", "replace")[:80]
                loc = "%s/%s" % (t, key) if key else "%s#%d" % (t, i)
                for v in row:
                    for rule, secret in _sqlite_scan_value(v, min_entropy):
                        yield _make(str(path), i, session, rule, secret, loc)
    finally:
        con.close()


def scan_file(path: Path, min_entropy: Optional[float]) -> Iterator[Finding]:
    if path.suffix.lower() in {".vscdb", ".sqlite", ".sqlite3", ".db"} or \
            path.name.lower().startswith("state.vscdb") or is_sqlite(path):
        if is_sqlite(path):
            yield from scan_sqlite(path, min_entropy)
            return
    yield from scan_lines(path, min_entropy)
