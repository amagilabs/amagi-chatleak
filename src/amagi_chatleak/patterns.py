"""Gitleaks-style regex pack plus the matching engine."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional

from .util import is_placeholder, shannon_entropy


@dataclass(frozen=True)
class Rule:
    name: str
    regex: "re.Pattern[str]"
    group: int = 0          # capture group that holds the secret
    entropy: bool = True    # apply the Shannon entropy guard
    structured: bool = False  # key blocks / JWTs: skip placeholder + entropy on whole match


def _r(pat: str, flags: int = 0) -> "re.Pattern[str]":
    return re.compile(pat, flags)


# Order matters: earlier rules claim their span first, so a DB URL is not also
# reported as a password assignment, and sk-ant- is not also reported as OpenAI.
RULES: List[Rule] = [
    Rule("private-key",
         _r(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[A-Za-z0-9+/=\s\\]{40,16384}"
            r"(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?"),
         entropy=False, structured=True),
    Rule("db-url-password",
         _r(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://"
            r"[^\s:/@'\"\\]+:([^\s@/'\"\\]+)@[^\s'\"\\]+"),
         group=1, entropy=False),
    Rule("anthropic-key", _r(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    Rule("openai-key", _r(r"\bsk-(?:proj-)?(?!ant-)[A-Za-z0-9_\-]{20,}")),
    Rule("github-token", _r(r"\bgh[pousr]_[A-Za-z0-9]{36,}")),
    Rule("github-pat", _r(r"\bgithub_pat_[A-Za-z0-9_]{22,}")),
    Rule("stripe-key", _r(r"\b[sr]k_live_[A-Za-z0-9]{16,}")),
    Rule("slack-token", _r(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    Rule("google-api-key", _r(r"\bAIza[0-9A-Za-z_\-]{35}")),
    Rule("aws-access-key", _r(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("jwt",
         _r(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
         entropy=False, structured=True),
    Rule("aws-secret-key",
         _r(r"aws_?secret_?(?:access_?)?key[\\\"'\s]{0,4}[=:][\\\"'\s]{0,4}([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
            re.IGNORECASE),
         group=1),
    Rule("password-assign",
         _r(r"(?<![A-Za-z])(?:password|passwd|pwd)[\\\"']{0,2}\s*[=:]\s*[\\\"']{0,2}"
            r"([^\s\"'`\\,;(){}\[\]<>$]{8,})(?=[\s\"'`\\,;)}\]]|$)", re.IGNORECASE),
         group=1),
]

# Cheap pre-filter: most strings contain none of the rules' literal anchors.
_PRE = re.compile(r"-----BEGIN|://|sk-|gh[pousr]_|github_pat_|[sr]k_live_|xox|AIza|AKIA|ASIA|eyJ|aws|pass|pwd",
                  re.IGNORECASE)

RULE_NAMES = [r.name for r in RULES]


@dataclass
class Hit:
    rule: str
    start: int
    end: int
    secret: str


def scan_text(text: str, min_entropy: Optional[float] = 3.0) -> List[Hit]:
    """Find secrets in one string. `min_entropy=None` disables the entropy guard."""
    if not _PRE.search(text):
        return []
    hits: List[Hit] = []
    taken: List[tuple] = []
    for rule in RULES:
        for m in rule.regex.finditer(text):
            s, e = m.start(rule.group), m.end(rule.group)
            if s < 0:
                continue
            if any(s < te and ts < e for ts, te in taken):
                continue
            secret = m.group(rule.group)
            if rule.structured:
                if rule.name == "private-key":
                    body = re.sub(r"[\s\\]", "", secret.split("KEY-----", 1)[-1])
                    body = body.split("-----END")[0]
                    if len(body) < 40:
                        continue
                    if is_placeholder(body[:200]) and len(set(body)) < 8:
                        continue
            else:
                if is_placeholder(secret):
                    continue
                if rule.entropy and min_entropy is not None:
                    if shannon_entropy(secret) < min_entropy:
                        continue
            taken.append((s, e))
            hits.append(Hit(rule.name, s, e, secret))
    hits.sort(key=lambda h: h.start)
    return hits
