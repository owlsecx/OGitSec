from __future__ import annotations

import re
from typing import Optional

from .secret_rules import _I

_PLACEHOLDER_WORDS = (
    "example", "sample", "placeholder", "changeme", "change_me", "your_", "your-",
    "yourkey", "dummy", "fake", "xxxx", "redacted", "<", ">", "${", "{{", "%(",
    "insert", "replace", "todo", "fixme", "notreal", "not_real", "test1234",
    "password123", "secret123", "foobar", "lorem", "env(", "getenv", "os.environ",
    "process.env", "secrets.", "vault(", "\\n",
)


_PLACEHOLDER_EXACT = {
    "password", "passwd", "secret", "token", "changeme", "admin", "root", "none",
    "null", "undefined", "true", "false", "test", "testing", "xxxxxx", "******",
}


_FIXTURE_PATH = re.compile(
    r"(?:^|/)(?:tests?|spec|specs|__tests__|fixtures?|testdata|mocks?|examples?|samples?|docs?)/", _I)


_INLINE_ALLOW = re.compile(r"(?:ogitsec:\s*allow|nosec|gitleaks:allow|pragma:\s*allowlist\s+secret)", _I)


_SKIP_PATH = re.compile(
    r"(?:^|/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|"
    r"go\.sum|composer\.lock|Gemfile\.lock|.*\.min\.js|.*\.map)$", _I)


_CODE_FILE = re.compile(r"(?i)[\w./~-]*/[\w.-]+\.(?:key|pem|crt|cer|txt|json|ya?ml|conf|cfg|ini|py|js|php)")


def is_identifier(s: str) -> bool:
    """Names made of words (HTTPPasswordMgrWithDefaultRealm, node.token_value); random text is not."""
    if re.search(r"[^A-Za-z_.\-]", s):
        return False
    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", s)
    return len(words) > 1 and sum(map(len, words)) / len(words) >= 3.5


def is_placeholder(secret: str, line: str = "") -> Optional[str]:
    """Return a reason string if the candidate looks like a placeholder."""
    s = secret.strip().strip("'\"")
    low = s.lower()
    if not s:
        return "empty"
    if low in _PLACEHOLDER_EXACT:
        return "common word"
    for w in _PLACEHOLDER_WORDS:
        if w in low:
            return f"placeholder marker '{w}'"
    if len(set(s)) <= 2:
        return "repeated characters"
    if re.fullmatch(r"0+|1+|[xX*.\-_]+", s):
        return "all-zeros / mask"
    stripped = re.sub(r"[^A-Za-z0-9]", "", s)
    if stripped and re.fullmatch(r"(?:0123456789|abcdef|abcdefghij|1234567890)+[0-9a-z]*", stripped.lower()):
        return "sequential pattern"
    if re.fullmatch(r"[a-z]+(?:_[a-z]+)+", s):
        return "identifier, not a secret"
    if re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", s):
        return "constant / env-var name"
    if re.fullmatch(r"[a-zA-Z]+\.[a-zA-Z]+(?:\.[a-zA-Z]+)*", s) and len(s) < 60:
        return "dotted identifier"
    if is_identifier(s):
        return "identifier, not a secret"
    if _CODE_FILE.fullmatch(s):
        return "path of a file"
    return None


def is_fixture_path(path: str) -> bool:
    return bool(_FIXTURE_PATH.search("/" + path.replace("\\", "/")))
