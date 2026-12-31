from __future__ import annotations

import json
import math
import re
import sys
import textwrap
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from .identity import __author__, __version__, __website__
from .allowlist_denylist import active_rules
from .ansi_colour_system import C, color
from .baseline import default_baseline_path, diff_baseline, load_baseline, save_baseline
from .configuration import CONFIG, _ALLOWLIST_FILE, _BASELINE_DIR, _CONFIG_FILE, _CONFIG_LIMITS, _DEFAULT_CONFIG, _DENYLIST_FILE, save_config
from .entropy_engine import classify_charset, entropy_threshold, shannon_entropy
from .export_txt_json_csv_sarif import _safe_name, offer_clipboard, offer_export, offer_save
from .false_positive_heuristics import is_placeholder
from .finding_model import _SEV_COLOR, sev_at_least, sev_label
from .gitignore_fallback_matcher_used_when_git_is_unavailable import PRE_COMMIT_HOOK, history_purge_guide, remediation_text, staged_files
from .line_scanner_shared_by_worktree_history_diff import ScanContext, find_repo_root, git_available, git_version, scan_line
from .rendering import render_diff, render_result
from .scan_orchestrator import run_scan
from .secret_rules import BUILTIN_RULES
from .ui_primitives import ask, confirm, err, hint, info, ok, print_header, section, table, warn

_LAST: Dict[str, Any] = {"result": None, "path": ""}


def _ask_path() -> Optional[str]:
    default = _LAST.get("path") or str(Path.cwd())
    p = ask("Repository / directory path", default).strip().strip("'\"")
    if not p:
        err("No path entered."); return None
    rp = Path(p).expanduser()
    if not rp.exists():
        err(f"Path not found: {rp}"); return None
    _LAST["path"] = str(rp.resolve())
    root = find_repo_root(str(rp))
    if root:
        ok(f"Git repository detected → {root}")
    elif not git_available():
        warn("git is not installed — filesystem scan only.")
    else:
        info("Not a git repository — filesystem scan only.")
    return str(rp.resolve())


def _run(path: str, **kw: Any) -> Dict[str, Any]:
    info("Scanning ... (Ctrl+C to stop)")
    res = run_scan(path, live=sys.stdout.isatty(), **kw)
    _LAST["result"] = res
    return res


def _finish(res: Dict[str, Any], label: str = "") -> None:
    if res.get("error"):
        err(res["error"]); return
    render_result(res)
    if res["findings"]:
        print()
        hint("Option [7] shows rotation steps & history clean-up guidance.")
    offer_export(res, label)


def module_full() -> None:
    print_header("Full Audit — worktree + history + hygiene")
    path = _ask_path()
    if not path:
        return
    depth = ask("History depth (commits)", str(CONFIG.get("history_depth", 500)))
    try:
        d = max(1, int(depth))
    except ValueError:
        warn("Invalid depth — using config value."); d = int(CONFIG.get("history_depth", 500))
    res = _run(path, worktree=True, history=True, hygiene=True, depth=d)
    _finish(res, "full")


def module_worktree() -> None:
    print_header("Working-Tree Secret Scan")
    path = _ask_path()
    if not path:
        return
    rg = confirm("Respect .gitignore?", CONFIG.get("respect_gitignore", True))
    res = _run(path, worktree=True, hygiene=False, respect_gitignore=rg)
    _finish(res, "worktree")


def module_history() -> None:
    print_header("Git History Secret Scan")
    if not git_available():
        err("git is not installed — history scanning is unavailable."); return
    path = _ask_path()
    if not path:
        return
    if not find_repo_root(path):
        err("Not a git repository."); return
    depth = ask("Max commits to walk", str(CONFIG.get("history_depth", 500)))
    since = ask("Only commits since (e.g. '6 months ago', blank = all)", "")
    try:
        d = max(1, int(depth))
    except ValueError:
        d = int(CONFIG.get("history_depth", 500))
    res = _run(path, worktree=False, history=True, hygiene=False, depth=d, since=since)
    _finish(res, "history")


def module_diff() -> None:
    print_header("Staged / Unstaged Diff Scan (pre-commit)")
    if not git_available():
        err("git is not installed — diff scanning is unavailable."); return
    path = _ask_path()
    if not path:
        return
    if not find_repo_root(path):
        err("Not a git repository."); return
    files = staged_files(path)
    info(f"{len(files)} staged file(s)" + (": " + ", ".join(files[:6]) if files else ""))
    inc_un = confirm("Include unstaged changes too?", False)
    res = _run(path, worktree=False, history=False, hygiene=False, staged=True, unstaged=inc_un)
    _finish(res, "diff")
    if res.get("error"):
        return
    blocking = [f for f in res["findings"] if sev_at_least(f["severity"], "high")]
    print()
    if blocking:
        err(f"{len(blocking)} high/critical finding(s) — a pre-commit gate would BLOCK this commit.")
    else:
        ok("No high/critical secrets in the diff — commit would pass the gate.")


def module_hygiene() -> None:
    print_header("Git Hygiene Check")
    path = _ask_path()
    if not path:
        return
    res = _run(path, worktree=False, history=False, hygiene=True)
    _finish(res, "hygiene")


def module_entropy() -> None:
    print_header("Entropy & String Tester")
    info("Paste a string (or a line of code) to analyse. Blank to return.")
    while True:
        s = ask("String")
        if not s:
            return
        ent = shannon_entropy(s)
        cs = classify_charset(s)
        thr = entropy_threshold(s)
        print(f"  │ Length    : {len(s)}   charset: {cs}   threshold: {thr}")
        clr = C.RED if ent >= thr else C.GREEN
        print(f"  │ Entropy   : {color(f'{ent:.3f}', clr)} bits/char "
              f"(max {math.log2(max(len(set(s)), 1)):.2f} for {len(set(s))} symbols)")
        ph = is_placeholder(s)
        if ph:
            print(f"  │ Heuristic : {color('placeholder — ' + ph, C.YELLOW)}")
        ctx = ScanContext()
        hits = scan_line(ctx, s, "<input>", 1, "worktree")
        if hits:
            for h in hits:
                print(f"  │ Match     : {sev_label(h['severity'])} {h['rule']} → {color(h['secret'], C.ORANGE)}")
        else:
            print(f"  │ Match     : {color('no rule matched', C.DIM)}")
        if ctx.suppressed:
            print(f"  │ Suppressed: {dict(ctx.suppressed)}")
        print()


def module_remediation() -> None:
    print_header("Remediation & History Clean-up Guidance")
    res = _LAST.get("result")
    if not res:
        info("No scan in this session — showing the generic guide.")
        print()
        print(history_purge_guide([], secrets_present=False))
        return
    txt = remediation_text(res["findings"])
    print()
    for ln in txt.splitlines():
        print("  " + (color(ln, C.CYAN) if ln.startswith("[") else ln))
    print()
    warn("OGitSec never rewrites history — commands above are guidance only.")
    offer_save(txt, f"ogitsec-remediation-{_safe_name(res['target'])}.txt")
    offer_clipboard(txt)


def module_baseline() -> None:
    print_header("Baseline / Diff")
    print(f"  {color('[1]', C.GREEN)}  Save baseline from last scan")
    print(f"  {color('[2]', C.GREEN)}  Scan now & compare with baseline")
    print(f"  {color('[3]', C.GREEN)}  List saved baselines")
    ch = ask("Choose", "2")
    if ch == "1":
        res = _LAST.get("result")
        if not res:
            err("Run a scan first."); return
        p = save_baseline(res, ask("Baseline file", str(default_baseline_path(res["target"]))))
        if p:
            ok(f"Baseline saved → {p} ({len(res['findings'])} fingerprints)")
    elif ch == "2":
        path = _ask_path()
        if not path:
            return
        bp = ask("Baseline file", str(default_baseline_path(path)))
        base = load_baseline(bp)
        if not base:
            return
        hist = confirm("Include history scan?", False)
        res = _run(path, worktree=True, history=hist, hygiene=True)
        d = diff_baseline(base, res)
        render_diff(d)
        if d["new"] and confirm("Update baseline to current state?", False):
            p = save_baseline(res, bp)
            if p:
                ok(f"Baseline updated → {p}")
    elif ch == "3":
        files = sorted(_BASELINE_DIR.glob("*.json")) if _BASELINE_DIR.is_dir() else []
        if not files:
            info(f"No baselines in {_BASELINE_DIR}"); return
        rows = []
        for f in files:
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                rows.append([f.name, data.get("created", "?"), str(len(data.get("fingerprints", []))),
                             data.get("target", "?")[-40:]])
            except (OSError, ValueError):
                rows.append([f.name, "unreadable", "-", "-"])
        table(["FILE", "CREATED", "FPS", "TARGET"], rows)
    else:
        err("Invalid choice.")


def module_allowlist() -> None:
    print_header("Allowlist / Denylist")
    al = Path(CONFIG.get("allowlist_file", str(_ALLOWLIST_FILE))).expanduser()
    dl = Path(CONFIG.get("denylist_file", str(_DENYLIST_FILE))).expanduser()
    rules, allow = active_rules()
    print(f"  │ Allowlist : {color(str(al), C.CYAN)} {'(exists)' if al.exists() else color('(missing)', C.DIM)}")
    print(f"  │             {allow.summary()}")
    deny = [r for r in rules if r.custom]
    print(f"  │ Denylist  : {color(str(dl), C.CYAN)} {'(exists)' if dl.exists() else color('(missing)', C.DIM)}")
    print(f"  │             {len(deny)} custom rule(s)")
    for e in allow.errors:
        warn(e)
    print()
    print(f"  {color('[1]', C.GREEN)}  Allow a fingerprint from last scan")
    print(f"  {color('[2]', C.GREEN)}  Add allowlist entry (fp:/rule:/path:/secret:/commit:)")
    print(f"  {color('[3]', C.GREEN)}  Add denylist rule (id|severity|regex)")
    print(f"  {color('[4]', C.GREEN)}  Create example files")
    print(f"  {color('[5]', C.GREEN)}  List built-in rules")
    print(f"  {color('[B]', C.RED)}  Back")
    ch = ask("Choose", "B").upper()
    if ch == "1":
        res = _LAST.get("result")
        if not res or not res["findings"]:
            err("No findings from a previous scan."); return
        for i, f in enumerate(res["findings"][:40], 1):
            print(f"  {color(f'[{i}]', C.GREEN)} {f['fingerprint']}  {f['rule'][:30]}  {f['path'][-30:]}")
        sel = ask("Number(s), comma-separated")
        picks = []
        for tok in sel.split(","):
            tok = tok.strip()
            if tok.isdigit() and 1 <= int(tok) <= min(40, len(res["findings"])):
                picks.append(res["findings"][int(tok) - 1])
        if not picks:
            err("Nothing selected."); return
        _append_line(al, [f"fp:{p['fingerprint']}  # {p['rule_id']} {p['path']}" for p in picks])
    elif ch == "2":
        e = ask("Entry")
        if e:
            _append_line(al, [e])
    elif ch == "3":
        e = ask("Rule (id|severity|regex)")
        if e:
            parts = e.split("|", 2)
            try:
                re.compile(parts[-1])
                _append_line(dl, [e])
            except re.error as ex:
                err(f"Invalid regex: {ex}")
    elif ch == "4":
        _write_examples(al, dl)
    elif ch == "5":
        rows = [[r.id, color(r.severity.upper(), _SEV_COLOR[r.severity]), r.family, r.name]
                for r in BUILTIN_RULES]
        table(["ID", "SEV", "FAMILY", "NAME"], rows, max_col=40)
        info(f"{len(BUILTIN_RULES)} built-in rules + entropy detector")


def _append_line(p: Path, lines: List[str]) -> None:
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as fh:
            for ln in lines:
                fh.write(ln.rstrip() + "\n")
        ok(f"Added {len(lines)} line(s) → {p}")
    except OSError as e:
        err(f"Cannot write {p}: {e}")


def _write_examples(al: Path, dl: Path) -> None:
    ex_allow = textwrap.dedent("""\
        # OGitSec allowlist — one entry per line
        # fp:<fingerprint>      suppress one finding (see report 'fp')
        # rule:<rule-id>        disable a rule (e.g. rule:twilio-account-sid)
        # path:<glob>           ignore paths (e.g. path:docs/*)
        # secret:<regex>        ignore secrets matching regex
        # commit:<sha-prefix>   ignore findings introduced by a commit
        path:*.md
        secret:^AKIA[0-9A-Z]{12}EXAMPLE$
        """)
    ex_deny = textwrap.dedent("""\
        # OGitSec denylist — custom rules: id|severity|regex  (group 1 = secret)
        # internal-token|high|\\b(owl_[A-Za-z0-9]{32})\\b
        """)
    for p, body in ((al, ex_allow), (dl, ex_deny)):
        if p.exists():
            info(f"{p} exists — left untouched.")
            continue
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
            ok(f"Created {p}")
        except OSError as e:
            err(f"Cannot write {p}: {e}")


def module_hook() -> None:
    print_header("Pre-commit Hook")
    hook = PRE_COMMIT_HOOK.format(ver=__version__, site=__website__)
    for ln in hook.splitlines():
        print("  " + color(ln, C.DIM))
    print()
    hint("Install manually:  OGitSec --print-hook > .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit")
    hint("CI usage:          OGitSec --path . --history --depth 200 --fail-on high --format sarif -o ogitsec.sarif")
    offer_save(hook, "pre-commit")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:56], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "mask_secrets" and not CONFIG[k]:
                warn("Secrets will appear in clear text in screens and reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                lo, hi = _CONFIG_LIMITS.get(k, (None, None))
                if isinstance(cur, float):
                    nv: Any = float(v)
                elif isinstance(cur, int):
                    nv = int(v)
                else:
                    nv = v
                if lo is not None and not lo <= nv <= hi:
                    raise ValueError(f"{k} must be {lo}–{hi}")
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OGitSec")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"git     : {git_version()}")
    print()
    section("Detection coverage")
    fam = Counter(r.family for r in BUILTIN_RULES)
    for k, v in fam.most_common():
        print(f"  │ {k:<10} {color('■' * v, C.CYAN)} {v}")
    print(f"  │ + Shannon-entropy detector (base64 ≥ {CONFIG['entropy_b64']}, hex ≥ {CONFIG['entropy_hex']})")
    print()
    hint("Read-only: OGitSec never modifies repositories or rewrites history.")
    hint("Exit codes: 0 clean / below --fail-on, 1 findings at threshold, 2 usage error.")
    hint("Scan only repositories you own or are authorised to assess.")
