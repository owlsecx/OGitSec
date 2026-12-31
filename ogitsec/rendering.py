from __future__ import annotations

from typing import Any, Dict, List

from .ansi_colour_system import C, color
from .finding_model import SOURCES, _SEV_COLOR, sev_at_least, sev_label
from .scan_orchestrator import risk_label, summarize
from .ui_primitives import ok, section, table, warn, wrap_print

def risk_bar(score: int, width: int = 20) -> str:
    filled = int(width * score / 100)
    label, clr = risk_label(score)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)


def render_repo(result: Dict[str, Any]) -> None:
    section("Target")
    r = result.get("repo", {})
    print(f"  │ Path      : {color(result['target'], C.CYAN)}")
    if r.get("is_git"):
        print(f"  │ Repo root : {color(r.get('root', ''), C.WHITE)}")
        if "branch" in r:
            print(f"  │ Branch    : {color(r.get('branch'), C.WHITE)}   HEAD {color(r.get('head'), C.DIM)}")
            print(f"  │ Commits   : {r.get('commits', 0)}   Tracked files: {r.get('tracked_files', 0)}"
                  f"   Remotes: {', '.join(r.get('remotes', [])) or '-'}")
    else:
        print(f"  │ Repo      : {color('not a git repository (filesystem mode)', C.ORANGE)}")
    print(f"  │ git       : {result.get('git', '?')}   Modes: {', '.join(result.get('modes', []))}")


def render_finding(f: Dict[str, Any], idx: int, verbose: bool = True) -> None:
    loc = f["path"] + (f":{f['line']}" if f.get("line") else "")
    src = SOURCES.get(f["source"], f["source"])
    print(f"  {color(f'{idx:>3}.', C.DIM)} {sev_label(f['severity'])} {color(f['rule'], C.WHITE + C.BOLD)}")
    print(f"       {color('at', C.DIM)} {color(loc, C.CYAN)}  {color('[' + src + ']', C.DIM)}")
    if f.get("commit"):
        print(f"       {color('commit', C.DIM)} {color(f['commit'][:12], C.MAGENTA)} "
              f"{color(f.get('date', '')[:19], C.DIM)} {color(f.get('author', ''), C.WHITE)}")
        if verbose and f.get("message"):
            print(f"       {color('msg', C.DIM)}    {f['message'][:80]}")
    if f.get("secret"):
        ent = f"  H={f['entropy']:.2f}" if f.get("entropy") else ""
        print(f"       {color('secret', C.DIM)} {color(f['secret'], C.ORANGE)}{color(ent, C.DIM)}"
              f"  {color('conf=' + f.get('confidence', ''), C.DIM)}")
    if verbose and f.get("context") and f["source"] != "hygiene":
        print(f"       {color('│', C.DIM)} {color(f['context'][:110], C.DIM)}")
    if f.get("detail") and f["source"] == "hygiene":
        wrap_print(f["detail"], indent=7)
    if f.get("occurrences", 1) > 1:
        occ = f["occurrences"]
        print(f"       {color(f'seen in {occ} commits', C.DIM)}")
    if verbose:
        print(f"       {color('fp', C.DIM)}     {color(f['fingerprint'], C.DIM)}")


def render_findings(findings: List[Dict[str, Any]], verbose: bool = True,
                    limit: int = 200, min_sev: str = "info") -> None:
    shown = [f for f in findings if sev_at_least(f["severity"], min_sev)]
    if not shown:
        ok("No findings at or above " + min_sev.upper() + ".")
        return
    for i, f in enumerate(shown[:limit], 1):
        render_finding(f, i, verbose)
        print()
    if len(shown) > limit:
        warn(f"{len(shown) - limit} more findings not shown — export for the full list.")


def render_summary(result: Dict[str, Any]) -> None:
    s = result.get("summary") or summarize(result.get("findings", []))
    section("Summary")
    lbl, clr = risk_label(s["risk"])
    risk = s["risk"]
    print(f"  │ Risk      : {risk_bar(risk)} {color(f'{risk:>3}/100', clr)} "
          f"{color(lbl, clr)}")
    sev_s = "  ".join(color(f"{k[:4].upper()} {v}", _SEV_COLOR[k]) for k, v in s["by_severity"].items())
    print(f"  │ Findings  : {color(str(s['total']), C.BOLD)}   {sev_s}")
    if s["by_source"]:
        print("  │ Sources   : " + ", ".join(f"{SOURCES.get(k, k)}={v}" for k, v in s["by_source"].items()))
    st = result.get("stats", {})
    if st:
        print(f"  │ Scanned   : {st.get('files_scanned', 0)} files / "
              f"{st.get('lines_scanned', 0):,} lines / {st.get('bytes_scanned', 0) / 1024:.0f} KB "
              f"in {st.get('duration_s', 0)}s  ({st.get('rules', 0)} rules)")
        sup = st.get("suppressed") or {}
        if sup:
            print("  │ Suppressed: " + ", ".join(f"{k}={v}" for k, v in sup.items()))
        sk = st.get("skipped") or {}
        if sk:
            print("  │ Skipped   : " + ", ".join(f"{k}={v}" for k, v in sk.items()))
    for f in result.get("accepted", [])[:10]:
        print(color(f"  │ Accepted  : {f['rule']} at {f['path']}:{f['line']}", C.DIM))
    for n in result.get("notes", []):
        warn(n)


def render_top_table(findings: List[Dict[str, Any]], n: int = 15) -> None:
    if not findings:
        return
    section("Top findings")
    rows = []
    for f in findings[:n]:
        rows.append([color(f["severity"].upper(), _SEV_COLOR[f["severity"]]),
                     f["rule"][:30], (f["path"] + (f":{f['line']}" if f["line"] else ""))[-40:],
                     f["commit"][:8] if f.get("commit") else f["source"]])
    table(["SEV", "RULE", "LOCATION", "COMMIT/SRC"], rows)


def render_result(result: Dict[str, Any], verbose: bool = True, min_sev: str = "info") -> None:
    render_repo(result)
    print()
    render_findings(result["findings"], verbose=verbose, min_sev=min_sev)
    render_summary(result)


def render_diff(d: Dict[str, Any]) -> None:
    section(f"Baseline diff (baseline: {d.get('baseline_created', '?')})")
    print(f"  │ New       : {color(str(len(d['new'])), C.RED if d['new'] else C.GREEN)}")
    print(f"  │ Fixed     : {color(str(len(d['fixed'])), C.GREEN)}")
    print(f"  │ Unchanged : {d['unchanged']}")
    if d["new"]:
        print()
        render_findings(d["new"], verbose=False)
    if d["fixed"]:
        section("Resolved since baseline")
        for f in d["fixed"][:30]:
            print(f"  │ {color('[✔]', C.GREEN)} {f.get('rule_id', '?')} "
                  f"{f.get('path', '')}:{f.get('line', '')} {color(f.get('fingerprint', ''), C.DIM)}")
