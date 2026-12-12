from __future__ import annotations

import math
import re
from collections import Counter
from typing import Iterator, Optional, Tuple

from .configuration import CONFIG
from .secret_rules import _I

_B64_CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")


_HEX_CHARS = set("0123456789abcdefABCDEF")


def shannon_entropy(data: str, alphabet: Optional[set] = None) -> float:
    """Shannon entropy in bits per character (restricted to alphabet if given)."""
    if not data:
        return 0.0
    if alphabet is not None:
        data = "".join(ch for ch in data if ch in alphabet)
        if not data:
            return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def classify_charset(s: str) -> str:
    if s and all(ch in _HEX_CHARS for ch in s):
        return "hex"
    if s and all(ch in _B64_CHARS for ch in s):
        return "base64"
    return "mixed"


def entropy_threshold(s: str) -> float:
    cs = classify_charset(s)
    if cs == "hex":
        return float(CONFIG.get("entropy_hex", 3.0))
    return float(CONFIG.get("entropy_b64", 4.3))


_ENTROPY_TOKEN = re.compile(r"""['"=:\s]([A-Za-z0-9+/=_\-]{20,200})(?:['"\s,;]|$)""")


_ENTROPY_CONTEXT = re.compile(
    r"(?:key|secret|token|passw|pwd|auth|credential|api|bearer|signature|salt|private)", _I)


def entropy_candidates(line: str) -> Iterator[Tuple[str, float]]:
    """Yield high-entropy tokens that appear in a secret-ish context."""
    if not _ENTROPY_CONTEXT.search(line):
        return
    for m in _ENTROPY_TOKEN.finditer(" " + line):
        tok = m.group(1)
        if len(tok) < int(CONFIG.get("min_secret_len", 16)):
            continue
        ent = shannon_entropy(tok)
        if ent >= entropy_threshold(tok):
            yield tok, ent
