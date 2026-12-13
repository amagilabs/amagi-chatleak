"""Synthetic secret builders. Every value is random-looking but fake and is
assembled at runtime from fragments, so no scanner-tripping literal lives in the repo."""
import base64
import json
import random
import string

ALNUM = string.ascii_letters + string.digits
UPPER_DIGIT = string.ascii_uppercase + string.digits
URLSAFE = ALNUM + "_-"
B64 = ALNUM + "+/"


def rs(seed, n, alphabet=ALNUM):
    r = random.Random(seed)
    return "".join(r.choice(alphabet) for _ in range(n))


def b64url(s):
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def fake(kind, seed=1):
    """Return the fake secret for a rule name (the exact string a scanner should capture)."""
    if kind == "aws-access-key":
        return "AK" + "IA" + rs(seed, 16, UPPER_DIGIT)
    if kind == "aws-secret-key":
        return rs(seed, 40, B64)
    if kind == "github-token":
        return "gh" + "p_" + rs(seed, 36)
    if kind == "github-token-oauth":
        return "gh" + "o_" + rs(seed, 36)
    if kind == "github-pat":
        return "github" + "_pat_" + rs(seed, 40, ALNUM + "_")
    if kind == "stripe-key":
        return "sk_" + "live_" + rs(seed, 24)
    if kind == "stripe-restricted":
        return "rk_" + "live_" + rs(seed, 24)
    if kind == "openai-key":
        return "sk" + "-" + rs(seed, 48)
    if kind == "openai-proj":
        return "sk" + "-proj-" + rs(seed, 48, URLSAFE)
    if kind == "anthropic-key":
        return "sk" + "-ant-api03-" + rs(seed, 60, URLSAFE)
    if kind == "slack-token":
        return "xo" + "xb-" + "123456789012-123456789012-" + rs(seed, 24)
    if kind == "google-api-key":
        return "AI" + "za" + rs(seed, 35, URLSAFE)
    if kind == "jwt":
        return (b64url(json.dumps({"alg": "HS256", "typ": "JWT"})) + "." +
                b64url(json.dumps({"sub": "u-" + rs(seed, 6), "role": "x"})) + "." + rs(seed, 43, URLSAFE))
    if kind == "private-key":
        body = "\n".join(rs(seed + i, 64, B64) for i in range(4))
        return "-----BEGIN " + "RSA PRIVATE KEY-----\n" + body + "\n-----END " + "RSA PRIVATE KEY-----"
    if kind == "db-url-password":
        return rs(seed, 14)
    if kind == "password-assign":
        return rs(seed, 14)
    raise KeyError(kind)


def embed(kind, secret):
    """A realistic sentence containing the secret."""
    if kind == "aws-secret-key":
        return "aws_secret_access_key = " + secret
    if kind == "db-url-password":
        return "postgres://app:" + secret + "@db.internal:5432/prod"
    if kind == "password-assign":
        return "DB_PASSWORD=" + secret
    return "export TOKEN=" + secret + " # from env"


KINDS = ["aws-access-key", "aws-secret-key", "github-token", "github-token-oauth", "github-pat",
         "stripe-key", "stripe-restricted", "openai-key", "openai-proj", "anthropic-key",
         "slack-token", "google-api-key", "jwt", "private-key", "db-url-password", "password-assign"]


def rule_of(kind):
    return {"github-token-oauth": "github-token", "stripe-restricted": "stripe-key",
            "openai-proj": "openai-key"}.get(kind, kind)


def jsonl_line(text, session="sess-1111", **extra):
    d = {"type": "user", "sessionId": session, "message": {"role": "user", "content": text}}
    d.update(extra)
    return json.dumps(d)
