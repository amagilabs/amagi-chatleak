"""Find where AI agents keep chat histories, and walk user-supplied paths.

Only the directories listed here (or paths the user passes) are ever read.
"""
from __future__ import annotations

import fnmatch
import os
import sys
from pathlib import Path
from typing import Iterable, Iterator, List

TEXT_EXT = {".jsonl", ".ndjson", ".json", ".txt", ".md", ".log"}
SQLITE_EXT = {".vscdb", ".sqlite", ".sqlite3", ".db"}
SQLITE_MAGIC = b"SQLite format 3\x00"


def is_sqlite(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(16) == SQLITE_MAGIC
    except OSError:
        return False


def _editor_roots(home: Path) -> List[Path]:
    roots: List[Path] = []
    appdata = os.environ.get("APPDATA")
    for app in ("Cursor", "Code"):
        if sys.platform.startswith("win"):
            base = Path(appdata) if appdata else home / "AppData" / "Roaming"
            roots.append(base / app / "User")
        elif sys.platform == "darwin":
            roots.append(home / "Library" / "Application Support" / app / "User")
        else:
            roots.append(home / ".config" / app / "User")
    return roots


def discover(home: Path = None) -> List[Path]:
    """Existing history locations (directories or files) for the supported agents."""
    home = Path(home) if home else Path.home()
    cands: List[Path] = [
        home / ".claude" / "projects",          # Claude Code
        home / ".codex" / "sessions",           # Codex
        home / ".codex" / "history.jsonl",
        home / ".cursor" / "chats",             # Cursor
    ]
    for root in _editor_roots(home):
        cands.append(root / "workspaceStorage")  # Cursor / VS Code chat stores
        cands.append(root / "globalStorage" / "state.vscdb")
    seen, out = set(), []
    for c in cands:
        if c.exists() and str(c) not in seen:
            seen.add(str(c))
            out.append(c)
    return out


def _wanted_in_walk(p: Path) -> bool:
    ext = p.suffix.lower()
    name = p.name.lower()
    return ext in TEXT_EXT or ext in SQLITE_EXT or name.startswith("state.vscdb")


def excluded(path: Path, patterns: Iterable[str]) -> bool:
    s = str(path).replace("\\", "/")
    for pat in patterns:
        pat = pat.replace("\\", "/")
        if fnmatch.fnmatch(s, pat) or fnmatch.fnmatch(path.name, pat) or fnmatch.fnmatch(s, "*/" + pat + "/*"):
            return True
    return False


def iter_files(paths: Iterable[Path], exclude: Iterable[str] = ()) -> Iterator[Path]:
    """Yield candidate files under the given paths. Never follows symlinked dirs."""
    exclude = list(exclude)
    for root in paths:
        root = Path(root)
        if root.is_file():
            if not excluded(root, exclude):
                yield root  # explicit file: scan whatever extension it has
            continue
        for dp, dns, fns in os.walk(root, followlinks=False):
            dns.sort()
            for fn in sorted(fns):
                p = Path(dp) / fn
                if p.is_symlink() or not _wanted_in_walk(p):
                    continue
                if excluded(p, exclude):
                    continue
                yield p
