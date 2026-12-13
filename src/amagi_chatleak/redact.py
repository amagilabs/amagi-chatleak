"""In-place redaction for text/JSONL files, with backup and verification.

SQLite stores are never modified: the owning editor may hold them open, and a
partial rewrite could corrupt your chat history. Close the editor and clear
those chats from inside it instead.
"""
from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from .scan import Finding, scan_lines


@dataclass
class RedactResult:
    path: str
    backup: str = ""
    replaced: int = 0
    remaining: int = 0
    error: str = ""


def backup_path(path: Path) -> Path:
    ts = time.strftime("%Y%m%d-%H%M%S")
    b = path.with_name("%s.bak-chatleak-%s" % (path.name, ts))
    i = 1
    while b.exists():
        b = path.with_name("%s.bak-chatleak-%s-%d" % (path.name, ts, i))
        i += 1
    return b


def _variants(secret: str) -> List[str]:
    out = {secret,
           json.dumps(secret, ensure_ascii=True)[1:-1],
           json.dumps(secret, ensure_ascii=False)[1:-1]}
    out |= {v.replace("/", "\\/") for v in list(out)}
    return sorted(out, key=len, reverse=True)


def _valid_json(s: str) -> Optional[bool]:
    s = s.strip()
    if not s or s[0] not in "{[":
        return None
    try:
        json.loads(s)
        return True
    except ValueError:
        return False


def redact_file(path: Path, findings: List[Finding], min_entropy: Optional[float]) -> RedactResult:
    res = RedactResult(str(path))
    by_line: Dict[int, List[Finding]] = {}
    for f in findings:
        by_line.setdefault(f.line, []).append(f)
    bak = backup_path(path)
    try:
        shutil.copy2(path, bak)
    except OSError as e:
        res.error = "backup failed, file untouched: %s" % e
        return res
    res.backup = str(bak)
    try:
        with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as f:
            lines = f.readlines()
        for n, fl in by_line.items():
            text = lines[n - 1]
            before_ok = _valid_json(text)
            for fi in sorted(fl, key=lambda x: -len(x.secret)):
                for v in _variants(fi.secret):
                    if v in text:
                        text = text.replace(v, "[REDACTED:%s]" % fi.type)
                        res.replaced += 1
                        break
            if before_ok and not _valid_json(text):
                raise ValueError("line %d would no longer be valid JSON" % n)
            lines[n - 1] = text
        tmp = path.with_name(path.name + ".chatleak-tmp")
        with open(tmp, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.writelines(lines)
        os.replace(tmp, path)
        res.remaining = sum(1 for _ in scan_lines(path, min_entropy))
        if res.remaining:
            res.error = "%d secret(s) still present after redaction; backup kept" % res.remaining
    except Exception as e:  # restore original on any failure
        shutil.copy2(bak, path)
        res.error = "redaction failed, original restored: %s" % e
    return res
