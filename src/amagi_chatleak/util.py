"""Masking, entropy and placeholder helpers."""
from __future__ import annotations

import math
import re
from collections import Counter


def shannon_entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def mask(secret: str) -> str:
    """Return a safe display form. Never returns the full secret.

    Long secrets show first 4 and last 2 characters; short ones show nothing.
    """
    n = len(secret)
    if n >= 16:
        return "%s...%s (len %d)" % (secret[:4], secret[-2:], n)
    return "**** (len %d)" % n


PLACEHOLDER_SUBSTRINGS = (
    "example", "xxxx", "your_", "your-", "yourkey", "your key", "***", "...",
    "changeme", "change_me", "placeholder", "redacted", "dummy", "sample",
    "<", ">", "${", "$(", "{{", "000000", "insert", "replace", "fake_",
)

_NO_ALNUM = re.compile(r"^[\W_]*$")


def is_placeholder(secret: str) -> bool:
    """True for obvious non-secrets: example keys, xxxx, ***, ${VAR}, repeated chars."""
    low = secret.lower()
    if any(p in low for p in PLACEHOLDER_SUBSTRINGS):
        return True
    if _NO_ALNUM.match(secret):
        return True
    body = re.sub(r"[^A-Za-z0-9]", "", low)
    if len(body) >= 8 and len(set(body)) <= 3:
        return True
    return False
