"""Command line interface."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .redact import redact_file
from .scan import Finding, scan_file
from .sources import discover, iter_files, is_sqlite

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="amagi-chatleak",
        description="Find API keys, tokens, passwords and connection strings in local AI-agent "
                    "chat histories (Claude Code, Cursor/VS Code, Codex). Secrets are always masked. "
                    "Exit 0 clean, 1 findings, 2 error.")
    p.add_argument("paths", nargs="*", metavar="PATH", help="same as --path")
    p.add_argument("--path", action="append", default=[], metavar="PATH",
                   help="file or directory to scan (repeatable). Default: discover known agent history locations")
    p.add_argument("--list-sources", action="store_true", help="print discovered history locations and exit")
    p.add_argument("--json", action="store_true", help="JSON report (secrets masked)")
    p.add_argument("--redact", action="store_true",
                   help="rewrite text/JSONL files in place, replacing secrets with [REDACTED:type]. "
                        "Writes a .bak-chatleak-<timestamp> backup first and re-scans to verify. "
                        "SQLite stores are never modified.")
    p.add_argument("--min-entropy", type=float, default=3.0, metavar="BITS",
                   help="drop matches whose Shannon entropy is below this (default 3.0)")
    p.add_argument("--no-entropy", action="store_true", help="disable the entropy guard")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip files matching this glob (repeatable)")
    p.add_argument("-q", "--quiet", action="store_true", help="only print the summary line")
    p.add_argument("--version", action="version", version="amagi-chatleak " + __version__)
    return p


def _out(s: str = "") -> None:
    sys.stdout.write(s + "\n")


def main(argv: Optional[List[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    args = build_parser().parse_args(argv)
    if args.min_entropy < 0:
        sys.stderr.write("error: --min-entropy must be >= 0\n")
        return EXIT_ERROR
    min_entropy = None if args.no_entropy else args.min_entropy

    if args.list_sources:
        for p in discover():
            _out(str(p))
        return EXIT_CLEAN

    given = [Path(x) for x in list(args.path) + list(args.paths)]
    if given:
        missing = [p for p in given if not p.exists()]
        if missing:
            for p in missing:
                sys.stderr.write("error: path not found: %s\n" % p)
            return EXIT_ERROR
        roots = given
    else:
        roots = discover()
        if not roots:
            sys.stderr.write("error: no agent history locations found; pass --path\n")
            return EXIT_ERROR

    findings: List[Finding] = []
    errors: List[str] = []
    files = 0
    for f in iter_files(roots, args.exclude):
        files += 1
        try:
            findings.extend(scan_file(f, min_entropy))
        except Exception as e:  # unreadable / locked / corrupt: report, keep going
            errors.append("%s: %s: %s" % (f, type(e).__name__, e))

    redactions = []
    if args.redact and findings:
        by_file = {}
        for fi in findings:
            by_file.setdefault(fi.path, []).append(fi)
        remaining: List[Finding] = []
        for path, fl in by_file.items():
            p = Path(path)
            if is_sqlite(p):
                errors.append("%s: sqlite store not modified (close the editor and clear chats inside it)" % path)
                remaining.extend(fl)
                continue
            r = redact_file(p, fl, min_entropy)
            redactions.append(r)
            if r.error:
                errors.append("%s: %s" % (path, r.error))
                remaining.extend(fl)
        findings = remaining

    code = EXIT_FINDINGS if findings else EXIT_CLEAN
    if files == 0 and not errors and given:
        sys.stderr.write("error: nothing to scan under the given paths\n")
        return EXIT_ERROR

    if args.json:
        _out(json.dumps({
            "version": __version__, "files_scanned": files,
            "findings": [f.public() for f in findings],
            "redacted": [{"path": r.path, "backup": r.backup, "replaced": r.replaced,
                          "error": r.error} for r in redactions],
            "errors": errors}, indent=2))
        return code

    if not args.quiet:
        cur = None
        for f in sorted(findings, key=lambda x: (x.path, x.line, x.type)):
            if f.path != cur:
                cur = f.path
                _out(cur)
            where = ("  at %s" % f.location) if f.location else ""
            _out("  line %-5d %-16s %s%s  session %s" % (f.line, f.type, f.masked, where, f.session))
        for r in redactions:
            if not r.error:
                _out("redacted %d secret(s) in %s" % (r.replaced, r.path))
                _out("  backup (still contains the originals, delete it when done): %s" % r.backup)
    for e in errors:
        sys.stderr.write("warning: %s\n" % e)
    nf = len({f.path for f in findings})
    if findings:
        _out("%d finding(s) in %d file(s), %d file(s) scanned" % (len(findings), nf, files))
        _out("Rotate any key listed here: removing it from the history does not revoke it.")
    elif redactions and not errors:
        _out("redaction verified: re-scan is clean, %d file(s) scanned" % files)
        _out("Rotate the exposed keys: redaction does not revoke them.")
    else:
        _out("clean: no secrets found, %d file(s) scanned" % files)
    return code
