from __future__ import annotations

from .ansi_colour_system import set_no_color

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import ansi_colour_system as ui
from .identity import __author__, __version__, __website__
from .baseline import diff_baseline, load_baseline, save_baseline
from .configuration import CONFIG
from .entropy_engine import classify_charset, shannon_entropy
from .export_txt_json_csv_sarif import _FORMATTERS, result_to_txt
from .finding_model import SEVERITIES, sev_at_least
from .gitignore_fallback_matcher_used_when_git_is_unavailable import PRE_COMMIT_HOOK, history_purge_guide, remediation_text
from .line_scanner_shared_by_worktree_history_diff import ScanContext, git_available, scan_line
from .rendering import render_diff, render_result
from .scan_orchestrator import run_scan, summarize
from .secret_rules import BUILTIN_RULES
from .ui_primitives import banner

_EPILOG = """examples:
  OGitSec --path ~/src/app                     worktree + hygiene scan
  OGitSec --path . --history --depth 1000      include git history
  OGitSec --path . --staged --fail-on high     pre-commit gate (exit 1)
  OGitSec --path . --staged --unstaged         all pending changes
  OGitSec --path . --history --format sarif -o ogitsec.sarif
  OGitSec --path . --json -o report.json
  OGitSec --path . --save-baseline             snapshot fingerprints
  OGitSec --path . --baseline FILE --new-only --fail-on medium
  OGitSec --string "aws_secret_access_key=..." test a single string
  OGitSec --print-hook > .git/hooks/pre-commit
  OGitSec --purge-guide --path .               filter-repo / BFG guidance

exit codes: 0 = ok, 1 = findings at/above --fail-on, 2 = usage / runtime error
"""


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        try:
            sys.stdout.write(text if text.endswith("\n") else text + "\n")
        except BrokenPipeError:
            pass
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OGitSec",
        description=f"OGitSec v{__version__} — Git repository secret & history auditor ({__website__})",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version",
                    version=f"OGitSec {__version__} ({__author__}, {__website__})")
    g = ap.add_argument_group("scan scope")
    g.add_argument("--path", "-p", default=None, metavar="REPO", help="repository or directory (default: .)")
    g.add_argument("--history", action="store_true", help="scan git history (git log -p --all)")
    g.add_argument("--history-only", action="store_true", help="history only (no worktree)")
    g.add_argument("--staged", action="store_true", help="scan staged changes (git diff --cached)")
    g.add_argument("--unstaged", action="store_true", help="scan unstaged changes (git diff)")
    g.add_argument("--no-worktree", action="store_true", help="skip working-tree scan")
    g.add_argument("--no-hygiene", action="store_true", help="skip git hygiene checks")
    g.add_argument("--depth", type=int, metavar="N", help="max commits for history (config default)")
    g.add_argument("--since", default="", metavar="DATE", help="history since (git date syntax)")
    g.add_argument("--no-gitignore", action="store_true", help="scan ignored files too")
    g.add_argument("--no-entropy", action="store_true", help="disable generic entropy detector")
    g.add_argument("--include-fixtures", action="store_true", help="do not downgrade test/fixture paths")
    g.add_argument("--timeout", type=float, metavar="SEC", help="git subprocess timeout")
    o = ap.add_argument_group("output")
    o.add_argument("--json", action="store_true", help="JSON output (same as --format json)")
    o.add_argument("--format", "-f", choices=list(_FORMATTERS) + ["text"], default="text")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to file")
    o.add_argument("--show-secrets", action="store_true", help="do not mask secrets (careful!)")
    o.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide lower findings")
    o.add_argument("--quiet", "-q", action="store_true", help="summary line only")
    o.add_argument("--remediation", action="store_true", help="print remediation plan")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    c = ap.add_argument_group("CI / baseline")
    c.add_argument("--fail-on", choices=SEVERITIES, metavar="SEV",
                   help="exit 1 if a finding >= SEV (critical|high|medium|low|info)")
    c.add_argument("--baseline", metavar="FILE", help="compare with baseline fingerprints")
    c.add_argument("--new-only", action="store_true", help="with --baseline: report only new findings")
    c.add_argument("--save-baseline", nargs="?", const="", metavar="FILE",
                   help="save fingerprints (default ~/OGitSec/baselines/)")
    c.add_argument("--allowlist", metavar="FILE", help="allowlist file override")
    c.add_argument("--denylist", metavar="FILE", help="denylist (custom rules) file override")
    t = ap.add_argument_group("utilities")
    t.add_argument("--string", metavar="TEXT", help="test a single string / line")
    t.add_argument("--print-hook", action="store_true", help="print pre-commit hook script")
    t.add_argument("--purge-guide", action="store_true", help="print history clean-up guide")
    t.add_argument("--list-rules", action="store_true", help="list built-in rules")
    return ap


def cli_main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0) if e.code in (0, None) else 2
    if a.no_color:
        set_no_color(True)
    if a.show_secrets:
        CONFIG["mask_secrets"] = False
    if a.no_gitignore:
        CONFIG["respect_gitignore"] = False
    if a.include_fixtures:
        CONFIG["skip_fixtures"] = False
    if a.timeout:
        CONFIG["git_timeout"] = max(5.0, float(a.timeout))
    for given in (a.allowlist, a.denylist):
        if given and not Path(given).expanduser().is_file():
            print(f"[ERROR] list not found: {given}", file=sys.stderr)
            return 2
    if a.new_only and not a.baseline:
        print("[ERROR] --new-only needs --baseline FILE", file=sys.stderr)
        return 2
    if a.allowlist:
        CONFIG["allowlist_file"] = a.allowlist
    if a.denylist:
        CONFIG["denylist_file"] = a.denylist
    if a.depth is not None and a.depth < 1:
        print("[ERROR] --depth must be >= 1", file=sys.stderr)
        return 2
    if a.print_hook:
        return _emit(PRE_COMMIT_HOOK.format(ver=__version__, site=__website__), a.output)
    if a.list_rules:
        lines = [f"{r.id:<28} {r.severity:<9} {r.family:<9} {r.name}" for r in BUILTIN_RULES]
        lines.append(f"{'high-entropy-string':<28} {'medium':<9} {'entropy':<9} Shannon entropy detector")
        return _emit("\n".join(lines), a.output)
    if a.string is not None:
        ctx = ScanContext(entropy=not a.no_entropy)
        hits = scan_line(ctx, a.string, "<string>", 1, "worktree")
        res = {"tool": "OGitSec", "version": __version__, "target": "<string>",
               "entropy": round(shannon_entropy(a.string), 3), "findings": hits,
               "suppressed": dict(ctx.suppressed)}
        if a.json or a.format == "json":
            _emit(json.dumps(res, indent=2), a.output)
        else:
            lines = [f"entropy={res['entropy']}  charset={classify_charset(a.string)}"]
            lines += [f"[{h['severity'].upper()}] {h['rule']} → {h['secret']}" for h in hits] or ["no match"]
            if ctx.suppressed:
                lines.append(f"suppressed: {dict(ctx.suppressed)}")
            _emit("\n".join(lines), a.output)
        if a.fail_on and any(sev_at_least(h["severity"], a.fail_on) for h in hits):
            return 1
        return 0
    path = a.path or "."
    if not Path(path).expanduser().exists():
        print(f"[ERROR] path not found: {path}", file=sys.stderr)
        return 2
    if a.purge_guide:
        return _emit(history_purge_guide([], secrets_present=False), a.output)
    diff_mode = a.staged or a.unstaged
    worktree = not (a.no_worktree or a.history_only or diff_mode)
    history = a.history or a.history_only
    hygiene = not (a.no_hygiene or a.history_only or diff_mode)
    if (history or diff_mode) and not git_available():
        print("[!] git not found on PATH — history/diff scans unavailable; "
              "falling back to filesystem scan.", file=sys.stderr)
        worktree = True
    if not (worktree or history or diff_mode or hygiene):
        print("[ERROR] nothing to scan — all modes disabled", file=sys.stderr)
        return 2
    live = (not a.quiet) and sys.stderr.isatty() and sys.stdout.isatty() and a.format == "text" \
        and not a.json and not a.output
    try:
        res = run_scan(path, worktree=worktree, history=history, staged=a.staged,
                       unstaged=a.unstaged, hygiene=hygiene, depth=a.depth,
                       entropy=not a.no_entropy, live=live, since=a.since)
    except Exception as e:  # last-resort guard: CLI must never traceback
        print(f"[ERROR] scan failed: {e}", file=sys.stderr)
        return 2
    if res.get("error"):
        print(f"[ERROR] {res['error']}", file=sys.stderr)
        return 2
    report = res
    diff: Optional[Dict[str, Any]] = None
    if a.baseline:
        base = load_baseline(a.baseline)
        if base is None:
            return 2
        diff = diff_baseline(base, res)
        res["baseline"] = {"file": a.baseline, "new": len(diff["new"]),
                           "fixed": len(diff["fixed"]), "unchanged": diff["unchanged"]}
        if a.new_only:
            report = dict(res, findings=diff["new"], summary=summarize(diff["new"]))
    if a.min_severity != "info":
        kept = [f for f in report["findings"] if sev_at_least(f["severity"], a.min_severity)]
        hidden = len(report["findings"]) - len(kept)
        report = dict(report, findings=kept, notes=report["notes"] + (
            [f"{hidden} finding(s) below {a.min_severity} hidden, the risk counts them"] if hidden else []))
    if a.save_baseline is not None:
        p = save_baseline(res, a.save_baseline or None)
        if p:
            print(f"[+] baseline saved: {p} ({len(res['findings'])} fingerprints)", file=sys.stderr)
        else:
            return 2
    fmt = "json" if a.json else a.format
    if fmt == "text":
        if a.quiet:
            s = report["summary"]
            line = (f"OGitSec: {s['total']} finding(s) — " +
                    ", ".join(f"{k}={v}" for k, v in s["by_severity"].items() if v) +
                    f" — risk {s['risk']}/100")
            print(line if s["total"] else "OGitSec: clean — no findings", file=sys.stderr)
            for note in report["notes"]:
                print(f"[!] {note}", file=sys.stderr)
        else:
            if a.output:
                if _emit(result_to_txt(report), a.output):
                    return 2
            else:
                if not ui._NO_COLOR:
                    banner()
                render_result(report, verbose=True)
                if diff is not None:
                    render_diff(diff)
                if a.remediation:
                    print()
                    print(remediation_text(report["findings"]))
    else:
        fn, _ = _FORMATTERS[fmt]
        if _emit(fn(report), a.output):
            return 2
    if a.fail_on:
        hits = [f for f in report["findings"] if sev_at_least(f["severity"], a.fail_on)]
        if hits:
            print(f"[FAIL] {len(hits)} finding(s) at or above '{a.fail_on}'", file=sys.stderr)
            return 1
    return 0
