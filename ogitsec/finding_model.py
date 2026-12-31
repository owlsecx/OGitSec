from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional

from .ansi_colour_system import C, color
from .configuration import CONFIG

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]


_SEV_RANK: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}


_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]", "low": "[~]", "info": "[i]",
}


_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
}


SOURCES: Dict[str, str] = {
    "worktree": "Working tree",
    "history":  "Git history",
    "staged":   "Staged changes",
    "unstaged": "Unstaged changes",
    "hygiene":  "Repository hygiene",
}


def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))


def sev_at_least(sev: str, threshold: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(threshold, 99)


def sha(text: str, n: int = 16) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:n]


def mask_secret(s: str, force: Optional[bool] = None) -> str:
    """Mask a secret keeping a short prefix/suffix for identification."""
    do_mask = CONFIG.get("mask_secrets", True) if force is None else force
    if not do_mask:
        return s
    s = s.strip()
    if len(s) <= 8:
        return "*" * len(s)
    keep = 4 if len(s) < 24 else 6
    return s[:keep] + "*" * min(len(s) - keep - 2, 24) + s[-2:]


def make_finding(source: str, rule_id: str, rule_name: str, severity: str,
                 path: str, line: int = 0, secret: str = "", context: str = "",
                 entropy: float = 0.0, confidence: str = "high",
                 commit: str = "", author: str = "", date: str = "",
                 message: str = "", detail: str = "") -> Dict[str, Any]:
    if severity not in _SEV_RANK:
        severity = "info"
    shash = sha(secret, 24) if secret else sha(detail or rule_name, 24)
    fp = sha(f"{rule_id}|{path}|{shash}", 20)
    ctx = context.strip()
    if secret and CONFIG.get("mask_secrets", True):
        ctx = ctx.replace(secret, mask_secret(secret))
    if len(ctx) > 160:
        ctx = ctx[:157] + "..."
    return {
        "source": source, "rule_id": rule_id, "rule": rule_name, "severity": severity,
        "path": path, "line": line, "secret": mask_secret(secret) if secret else "",
        "secret_hash": shash, "fingerprint": fp, "context": ctx,
        "entropy": round(entropy, 2), "confidence": confidence,
        "commit": commit, "author": author, "date": date, "message": message,
        "detail": detail, "occurrences": 1,
    }
