from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from .allowlist_denylist import active_rules
from .configuration import CONFIG
from .entropy_engine import entropy_candidates, shannon_entropy
from .false_positive_heuristics import _INLINE_ALLOW, is_fixture_path, is_placeholder
from .finding_model import _SEV_RANK, make_finding

class ScanContext:
    """Carries rules, allowlist and statistics through a scan."""
    def __init__(self, entropy: Optional[bool] = None) -> None:
        self.rules, self.allow = active_rules()
        self.entropy = CONFIG.get("scan_entropy", True) if entropy is None else entropy
        self.suppressed: Counter = Counter()
        self.files_scanned = 0
        self.bytes_scanned = 0
        self.lines_scanned = 0
        self.skipped: Counter = Counter()
        self.notes: List[str] = []
        self.failed: List[str] = []             # stages that could not run
        self.accepted: List[Dict[str, Any]] = []

    def accept(self, f: Dict[str, Any], raw_secret: str = "") -> bool:
        """True when the allowlist accepts the finding; it stays listed as accepted."""
        if not self.allow.suppresses(f, raw_secret):
            return False
        self.suppressed["allowlist"] += 1
        if all(a["fingerprint"] != f["fingerprint"] for a in self.accepted):
            self.accepted.append(f)
        return True


_EXAMPLE_HOST = re.compile(r"@(?:[\w-]+\.)*example(?:\.(?:com|org|net))?(?![\w.-]*\w)", re.I)
_LONG_LINE = 4000


def _pieces(line: str) -> Iterator[str]:
    """Parts of a very long line; they overlap and are cut between words."""
    start = 0
    while len(line) - start > _LONG_LINE:
        end = start + _LONG_LINE
        cut = max(line.rfind(ch, end - 600, end) for ch in " ,;")
        end = cut + 1 if cut > 0 else end
        yield line[start:end]
        back = max(line.rfind(ch, end - 400, end - 200) for ch in " ,;")
        start = back + 1 if back > 0 else end - 300
    yield line[start:]


def scan_line(ctx: ScanContext, line: str, path: str, lineno: int, source: str,
              commit: str = "", author: str = "", date: str = "",
              message: str = "") -> List[Dict[str, Any]]:
    """Run all rules (and entropy) against a single line of any length."""
    ctx.lines_scanned += 1
    if len(line) <= _LONG_LINE:
        return _scan_piece(ctx, line, path, lineno, source, commit, author, date, message)
    found: Dict[str, Dict[str, Any]] = {}
    for part in _pieces(line):
        for f in _scan_piece(ctx, part, path, lineno, source, commit, author, date, message):
            found.setdefault(f["fingerprint"], f)
    return list(found.values())


def _scan_piece(ctx: ScanContext, line: str, path: str, lineno: int, source: str,
              commit: str = "", author: str = "", date: str = "",
              message: str = "") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    low = line.lower()
    inline_ok = bool(_INLINE_ALLOW.search(line))
    fixture = CONFIG.get("skip_fixtures", True) and is_fixture_path(path)
    seen: set = set()
    for rule in ctx.rules:
        if not rule.prefilter(low):
            continue
        for m in rule.regex.finditer(line):
            try:
                secret = m.group(rule.group) if rule.group else m.group(0)
            except IndexError:
                secret = m.group(0)
            if not secret or secret in seen:
                continue
            ent = shannon_entropy(secret)
            if rule.entropy and ent < rule.entropy:
                ctx.suppressed["low-entropy"] += 1
                continue
            if rule.family not in ("privkey",) and not rule.custom:
                reason = is_placeholder(secret, line)
                if rule.id == "generic-secret-assignment" and not m.group(1) and line[m.end():m.end() + 1] in ("(", "["):
                    reason = "code, not a value"
                if rule.family in ("url", "database") and _EXAMPLE_HOST.match(line, m.start(rule.group) + len(secret)):
                    reason = "example host"
                if reason:
                    ctx.suppressed["placeholder"] += 1
                    continue
            confidence = "high"
            sevr = rule.severity
            if fixture:
                confidence = "low"
                if _SEV_RANK[sevr] > _SEV_RANK["low"]:
                    sevr = "low"
            f = make_finding(source, rule.id, rule.name, sevr, path, lineno, secret, line,
                             ent, confidence, commit, author, date, message)
            if inline_ok:
                ctx.suppressed["inline-pragma"] += 1
                continue
            if ctx.accept(f, secret):
                continue
            seen.add(secret)
            out.append(f)
    if ctx.entropy and not inline_ok:
        for tok, ent in entropy_candidates(line):
            if any(tok in s or s in tok for s in seen):
                continue
            if is_placeholder(tok, line):
                ctx.suppressed["placeholder"] += 1
                continue
            sevr = "low" if fixture else "medium"
            f = make_finding(source, "high-entropy-string", "High-entropy string near secret keyword",
                             sevr, path, lineno, tok, line, ent,
                             "low" if fixture else "medium", commit, author, date, message)
            if ctx.accept(f, tok):
                continue
            seen.add(tok)
            out.append(f)
    return out


def scan_text(ctx: ScanContext, text: str, path: str, source: str = "worktree") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for i, line in enumerate(text.splitlines(), 1):
        findings.extend(scan_line(ctx, line, path, i, source))
    return findings


class GitError(Exception):
    pass


_GIT_BIN: Optional[str] = shutil.which("git")


def git_available() -> bool:
    return _GIT_BIN is not None


def git_version() -> str:
    if not _GIT_BIN:
        return "not installed"
    try:
        r = subprocess.run([_GIT_BIN, "--version"], capture_output=True, text=True, timeout=10)
        return r.stdout.strip().replace("git version ", "") or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _git_env() -> Dict[str, str]:
    env = dict(os.environ)
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_PAGER": "cat", "PAGER": "cat",
                "LC_ALL": "C", "GIT_OPTIONAL_LOCKS": "0"})
    return env


def run_git(repo: str, args: List[str], timeout: Optional[float] = None,
            check: bool = True, binary: bool = False) -> Any:
    """Run a read-only git command and return stdout (str or bytes)."""
    if not _GIT_BIN:
        raise GitError("git is not installed")
    t = float(timeout if timeout is not None else CONFIG.get("git_timeout", 120.0))
    cmd = [_GIT_BIN, "-C", repo, "-c", "core.quotepath=off", "-c", "color.ui=never"] + args
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=t, env=_git_env())
    except subprocess.TimeoutExpired:
        raise GitError(f"git {' '.join(args[:2])} timed out after {t:.0f}s")
    except OSError as e:
        raise GitError(f"cannot run git: {e}")
    if check and r.returncode != 0:
        msg = r.stderr.decode("utf-8", "replace").strip().splitlines()
        raise GitError(msg[-1] if msg else f"git exited with {r.returncode}")
    return r.stdout if binary else r.stdout.decode("utf-8", "replace")


def git_stream(repo: str, args: List[str], timeout: Optional[float] = None,
               max_bytes: Optional[int] = None) -> Iterator[str]:
    """Stream git stdout line-by-line with a wall-clock timeout and byte cap."""
    if not _GIT_BIN:
        raise GitError("git is not installed")
    t = float(timeout if timeout is not None else CONFIG.get("git_timeout", 120.0))
    cap = max_bytes if max_bytes is not None else int(CONFIG.get("max_history_mb", 256)) * 1024 * 1024
    cmd = [_GIT_BIN, "-C", repo, "-c", "core.quotepath=off", "-c", "color.ui=never"] + args
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=_git_env())
    except OSError as e:
        raise GitError(f"cannot run git: {e}")
    start = time.time()
    total = 0
    try:
        assert proc.stdout is not None
        for raw in proc.stdout:
            total += len(raw)
            if time.time() - start > t:
                raise GitError(f"git {args[0]} exceeded {t:.0f}s timeout (partial results kept)")
            if total > cap:
                raise GitError(f"git {args[0]} output exceeded {cap // 1048576} MB cap "
                               f"(partial results kept)")
            yield raw.decode("utf-8", "replace").rstrip("\n")
    finally:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.SubprocessError:
            pass


def find_repo_root(path: str) -> Optional[str]:
    """Return the work-tree root if `path` is inside a git repo."""
    p = Path(path).expanduser().resolve()
    if git_available():
        try:
            out = run_git(str(p if p.is_dir() else p.parent),
                          ["rev-parse", "--show-toplevel"], timeout=15).strip()
            return out or None
        except GitError:
            return None
    cur = p if p.is_dir() else p.parent
    for d in [cur] + list(cur.parents):
        if (d / ".git").exists():
            return str(d)
    return None


def git_dir(repo: str) -> Optional[Path]:
    d = Path(repo) / ".git"
    if d.is_dir():
        return d
    if d.is_file():
        try:
            txt = d.read_text(encoding="utf-8", errors="replace")
            m = re.search(r"gitdir:\s*(.+)", txt)
            if m:
                gd = Path(m.group(1).strip())
                return gd if gd.is_absolute() else (Path(repo) / gd).resolve()
        except OSError:
            return None
    return None


def repo_info(repo: str) -> Dict[str, Any]:
    info_d: Dict[str, Any] = {"path": repo, "is_git": False}
    root = find_repo_root(repo)
    if not root:
        return info_d
    info_d["is_git"] = True
    info_d["root"] = root
    if not git_available():
        return info_d
    def _q(args: List[str]) -> str:
        try:
            return run_git(root, args, timeout=20).strip()
        except GitError:
            return ""
    info_d["branch"] = _q(["rev-parse", "--abbrev-ref", "HEAD"]) or "(none)"
    info_d["head"] = _q(["rev-parse", "--short", "HEAD"]) or "(no commits)"
    cnt = _q(["rev-list", "--all", "--count"])
    info_d["commits"] = int(cnt) if cnt.isdigit() else 0
    info_d["remotes"] = [l for l in _q(["remote"]).splitlines() if l]
    info_d["tracked_files"] = len([l for l in _q(["ls-files"]).splitlines() if l])
    return info_d
