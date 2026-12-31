from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .configuration import CONFIG, _ALLOWLIST_FILE, _DENYLIST_FILE
from .finding_model import _SEV_RANK
from .secret_rules import BUILTIN_RULES, Rule

class Allowlist:
    """Allowlist file format (one entry per line, '#' comments):

        fp:<fingerprint>        suppress a specific finding
        rule:<rule-id>          disable a rule entirely
        path:<glob>             ignore matching paths
        secret:<regex>          ignore secrets matching regex
        commit:<sha-prefix>     ignore findings from a commit
        <regex>                 bare line = secret regex
    """
    def __init__(self) -> None:
        self.fingerprints: set = set()
        self.rules: set = set()
        self.paths: List[str] = []
        self.secrets: List[re.Pattern] = []
        self.commits: List[str] = []
        self.loaded_from: List[str] = []
        self.errors: List[str] = []

    def load(self, path: str) -> None:
        p = Path(path).expanduser()
        if not p.is_file():
            return
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as e:
            self.errors.append(f"{p}: {e}")
            return
        self.loaded_from.append(str(p))
        for n, raw in enumerate(lines, 1):
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            kind, _, val = ln.partition(":")
            kind = kind.lower()
            if kind == "fp" and val:
                self.fingerprints.add(val.split("#", 1)[0].strip())
            elif kind == "rule" and val:
                self.rules.add(val.strip())
            elif kind == "path" and val:
                self.paths.append(val.strip())
            elif kind == "commit" and val:
                self.commits.append(val.strip().lower())
            else:
                pat = val.strip() if kind == "secret" else ln
                try:
                    self.secrets.append(re.compile(pat))
                except re.error as e:
                    self.errors.append(f"{p}:{n}: bad regex ({e})")

    def path_allowed(self, path: str) -> bool:
        norm = path.replace("\\", "/")
        return any(fnmatch.fnmatch(norm, g) or fnmatch.fnmatch(os.path.basename(norm), g)
                   for g in self.paths)

    def suppresses(self, f: Dict[str, Any], raw_secret: str = "") -> bool:
        if f.get("fingerprint") in self.fingerprints or f.get("rule_id") in self.rules:
            return True
        if f.get("path") and self.path_allowed(f["path"]):
            return True
        c = (f.get("commit") or "").lower()
        if c and any(c.startswith(x) for x in self.commits):
            return True
        if raw_secret and any(rx.search(raw_secret) for rx in self.secrets):
            return True
        return False

    def summary(self) -> str:
        return (f"{len(self.fingerprints)} fp, {len(self.rules)} rules, {len(self.paths)} paths, "
                f"{len(self.secrets)} regex, {len(self.commits)} commits")


def load_denylist(path: str) -> Tuple[List[Rule], List[str]]:
    """Custom rules: `id|severity|regex` or `regex` per line."""
    rules: List[Rule] = []
    errors: List[str] = []
    p = Path(path).expanduser()
    if not p.is_file():
        return rules, errors
    try:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as e:
        return rules, [f"{p}: {e}"]
    for n, raw in enumerate(lines, 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split("|", 2)
        if len(parts) == 3 and parts[1].strip().lower() in _SEV_RANK:
            rid, sevr, pat = parts[0].strip(), parts[1].strip().lower(), parts[2]
        else:
            rid, sevr, pat = f"custom-{n}", "high", ln
        try:
            rx = re.compile(pat)
            grp = 1 if rx.groups >= 1 else 0
            rules.append(Rule(f"deny-{rid}", f"Denylist: {rid}", pat, sevr, "generic",
                              grp, None, 0.0, 0, custom=True))
        except re.error as e:
            errors.append(f"{p}:{n}: bad regex ({e})")
    return rules, errors


def active_rules() -> Tuple[List[Rule], Allowlist]:
    allow = Allowlist()
    allow.load(CONFIG.get("allowlist_file", str(_ALLOWLIST_FILE)))
    deny, derr = load_denylist(CONFIG.get("denylist_file", str(_DENYLIST_FILE)))
    allow.errors.extend(derr)
    rules = [r for r in BUILTIN_RULES if r.id not in allow.rules] + deny
    return rules, allow
