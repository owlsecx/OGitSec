from __future__ import annotations

import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity import __version__
from .ansi_colour_system import C
from .finding_model import SEVERITIES, _SEV_RANK
from .gitignore_fallback_matcher_used_when_git_is_unavailable import scan_diff, scan_history, scan_hygiene, scan_worktree
from .line_scanner_shared_by_worktree_history_diff import ScanContext, git_available, git_version, repo_info
from .ui_primitives import stamp

def run_scan(path: str, worktree: bool = True, history: bool = False, staged: bool = False,
             unstaged: bool = False, hygiene: bool = True, depth: Optional[int] = None,
             respect_gitignore: Optional[bool] = None, entropy: Optional[bool] = None,
             live: bool = False, since: str = "") -> Dict[str, Any]:
    """Run the selected scan modes and return a unified result dict."""
    t0 = time.time()
    target = str(Path(path).expanduser().resolve())
    ctx = ScanContext(entropy=entropy)
    result: Dict[str, Any] = {
        "tool": "OGitSec", "version": __version__, "generated": stamp(),
        "target": target, "modes": [], "findings": [], "notes": [],
        "git": git_version(), "repo": {},
    }
    if not Path(target).exists():
        result["notes"].append(f"path does not exist: {target}")
        result["error"] = "path not found"
        return result
    if not git_available():
        result["notes"].append("git not found on PATH — filesystem scan only "
                               "(history / staged / hygiene-in-history unavailable)")
    try:
        result["repo"] = repo_info(target)
    except Exception as e:
        result["notes"].append(f"repo info failed: {e}")
    stages: List[Tuple[str, Any]] = []
    if worktree:
        stages.append(("worktree", lambda: scan_worktree(target, respect_gitignore, ctx, live)))
    if history:
        stages.append(("history", lambda: scan_history(target, depth, ctx, live, since=since)))
    if staged or unstaged:
        stages.append(("diff", lambda: scan_diff(target, staged, unstaged, ctx)))
    if hygiene:
        stages.append(("hygiene", lambda: scan_hygiene(target, depth, ctx)))
    for name, fn in stages:
        result["modes"].append(name)
        try:
            found, _ = fn()
            result["findings"].extend(found)
        except KeyboardInterrupt:
            result["notes"].append(f"{name} scan interrupted — partial results")
            break
        except Exception as e:
            result["notes"].append(f"{name} scan error: {e}")
    result["findings"].sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["source"],
                                           f["path"], f["line"]))
    result["notes"].extend(ctx.notes + ctx.failed)
    result["accepted"] = ctx.accepted
    ran = set(result["modes"]) - {"history" if "history" in f else "diff" for f in ctx.failed}
    if ctx.failed and not ran & {"worktree", "history"}:
        result["error"] = "; ".join(ctx.failed)
    elif {"worktree", "history"} & ran and not ctx.files_scanned and not result["findings"]:
        result["error"] = f"nothing was scanned in {target}: no readable text file"
    if ctx.allow.errors:
        result["notes"].extend(ctx.allow.errors)
    result["stats"] = {
        "files_scanned": ctx.files_scanned, "bytes_scanned": ctx.bytes_scanned,
        "lines_scanned": ctx.lines_scanned, "rules": len(ctx.rules),
        "suppressed": dict(ctx.suppressed), "skipped": dict(ctx.skipped),
        "allowlist": ctx.allow.summary(), "duration_s": round(time.time() - t0, 2),
    }
    result["summary"] = summarize(result["findings"])
    return result


def summarize(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_sev = Counter(f["severity"] for f in findings)
    by_src = Counter(f["source"] for f in findings)
    by_rule = Counter(f["rule"] for f in findings)
    return {
        "total": len(findings),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "by_source": dict(by_src),
        "top_rules": by_rule.most_common(8),
        "risk": risk_score(findings),
    }


def risk_score(findings: List[Dict[str, Any]]) -> int:
    weights = {"critical": 40, "high": 20, "medium": 7, "low": 2, "info": 0}
    raw = sum(weights.get(f["severity"], 0) for f in findings)
    return min(100, raw)


def risk_label(score: int) -> Tuple[str, str]:
    if score >= 80:
        return "CRITICAL", C.RED + C.BOLD
    if score >= 40:
        return "HIGH", C.RED
    if score >= 15:
        return "MODERATE", C.ORANGE
    if score > 0:
        return "LOW", C.YELLOW
    return "CLEAN", C.GREEN
