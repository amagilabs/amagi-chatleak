#!/usr/bin/env python3
"""Generate synthetic agent-history fixtures under ./examples (gitignored).

Every secret is fake: random characters wearing a real key's prefix, assembled
from fragments at run time. Nothing here is, or was ever, a working credential.
Usage: python scripts/make_examples.py [OUT_DIR]
"""
import json
import random
import string
import sqlite3
import sys
from pathlib import Path

ALNUM = string.ascii_letters + string.digits


def rs(seed, n, alphabet=ALNUM):
    r = random.Random(seed)
    return "".join(r.choice(alphabet) for _ in range(n))


GH = "gh" + "p_" + rs(1, 36)
STRIPE = "sk_" + "live_" + rs(2, 24)
ANTHROPIC = "sk" + "-ant-api03-" + rs(3, 60, ALNUM + "_-")
AWS_ID = "AK" + "IA" + rs(4, 16, string.ascii_uppercase + string.digits)
AWS_SECRET = rs(5, 40, ALNUM + "+/")
DB_PW = rs(6, 14)
PEM = ("-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" +
       "\n".join(rs(10 + i, 64, ALNUM + "+/") for i in range(4)) +
       "\n-----END " + "OPENSSH PRIVATE KEY-----")


def line(session, role, text, **kw):
    d = {"type": role, "sessionId": session, "message": {"role": role, "content": text}}
    d.update(kw)
    return json.dumps(d)


def main(out):
    out = Path(out)
    claude = out / ".claude" / "projects" / "-home-dev-shop-api"
    claude.mkdir(parents=True, exist_ok=True)
    sid = "7f3c9a10-5b2e-4c1d-9a6f-0d8e1b2c3a4d"
    (claude / (sid + ".jsonl")).write_text("\n".join([
        line(sid, "user", "why does the deploy script fail?"),
        line(sid, "assistant", "Let me look at your environment."),
        line(sid, "user", "here is my .env: STRIPE_KEY=" + STRIPE + " and GITHUB_TOKEN=" + GH),
        line(sid, "assistant", "Both keys are set. The failure is a missing migration."),
        line(sid, "user", "DATABASE_URL=postgres://shop:" + DB_PW + "@db.internal:5432/orders"),
    ]) + "\n", encoding="utf-8")

    codex = out / ".codex" / "sessions" / "2026" / "12"
    codex.mkdir(parents=True, exist_ok=True)
    (codex / "rollout-2026-12-01.jsonl").write_text("\n".join([
        json.dumps({"type": "session_meta", "payload": {"id": "c0dex-5e55-1001"}}),
        json.dumps({"type": "response_item", "payload": {"text": "ran: cat ~/.aws/credentials"}}),
        json.dumps({"type": "response_item", "payload": {"text":
            "aws_access_key_id = " + AWS_ID + "\naws_secret_access_key = " + AWS_SECRET}}),
        json.dumps({"type": "response_item", "payload": {"text": "ran: cat deploy_key\n" + PEM}}),
    ]) + "\n", encoding="utf-8")

    ws = out / "Cursor" / "User" / "workspaceStorage" / "3a9f1c2e5d" 
    ws.mkdir(parents=True, exist_ok=True)
    db = ws / "state.vscdb"
    if db.exists():
        db.unlink()
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
    con.execute("INSERT INTO ItemTable VALUES (?, ?)", ("workbench.panel.aichat.view.aichat.chatdata", json.dumps(
        {"tabs": [{"bubbles": [{"type": "user", "text": "use this key: " + ANTHROPIC}]}]})))
    con.execute("INSERT INTO ItemTable VALUES (?, ?)", ("theme", "dark"))
    con.commit()
    con.close()

    clean = out / ".claude" / "projects" / "-home-dev-notes"
    clean.mkdir(parents=True, exist_ok=True)
    sid2 = "11111111-2222-4333-8444-555555555555"
    (clean / (sid2 + ".jsonl")).write_text("\n".join([
        line(sid2, "user", "explain password hashing with bcrypt"),
        line(sid2, "assistant", "Use a per-user salt and a work factor. Never store the password itself."),
    ]) + "\n", encoding="utf-8")
    print("wrote synthetic fixtures to", out)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "examples")
