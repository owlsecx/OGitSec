from __future__ import annotations

from typing import Any, Dict, List

from .identity import __author__, __version__, __website__
from .finding_model import SEVERITIES, SOURCES
from .gitignore_fallback_matcher_used_when_git_is_unavailable import _ROTATION, rule_family
from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
from .scan_orchestrator import risk_label


def result_to_html(result: Dict[str, Any]) -> str:
    """Self-contained report page; secrets appear as masked as in every other report."""
    s, st, repo = result["summary"], result.get("stats", {}), result.get("repo", {})
    findings = result["findings"]
    place = lambda f: f["path"] + (f":{f['line']}" if f["line"] else "")
    chip = lambda f: (html_chip(f["severity"], f["severity"]), "n")
    body = html_tiles([("Risk", f"{s['risk']}/100", risk_label(s["risk"])[0].lower())]
                      + [(k.capitalize(), s["by_severity"][k], "findings") for k in SEVERITIES[:4]]
                      + [("Scanned", st.get("files_scanned", 0), "files")])
    if s["by_source"]:
        body += html_bars("Findings by place", [(SOURCES.get(k, k), n) for k, n in s["by_source"].items()])
    if findings:
        rows: List[List[Any]] = []
        for f in findings:
            commit = f"{f['commit'][:12]} {f['date'][:10]} {f['author']}" if f.get("commit") else ""
            rows.append([chip(f), f["rule"], place(f), SOURCES.get(f["source"], f["source"]),
                         f["secret"] or f["detail"], commit, f["fingerprint"]])
        body += "<h2>Findings</h2>" + html_search("Filter by rule, file, author…") + html_table(
            ["Severity", "Rule", "Where", "Found in", "Secret or detail", "Commit", "Fingerprint"], rows, find=True)
        families = [x for x in dict.fromkeys(rule_family(f["rule_id"]) for f in findings) if x != "hygiene"]
        if families:
            body += "<h2>What to do</h2>" + html_table(
                ["Kind", "Step"], [[fam, tip] for fam in families for tip in _ROTATION.get(fam, _ROTATION["generic"])])
    else:
        body += "<h2>No findings</h2>"
    if result.get("accepted"):
        body += "<h2>Accepted by the allowlist, not counted</h2>" + html_table(
            ["Severity", "Rule", "Where", "Fingerprint"],
            [[chip(f), f["rule"], place(f), f["fingerprint"]] for f in result["accepted"]])
    meta = [("Generated", result["generated"]), ("Target", result["target"]), ("Modes", ", ".join(result["modes"]))]
    if repo.get("is_git"):
        meta.append(("Repository", f"{repo.get('branch', '?')} at {repo.get('head', '?')}, {repo.get('commits', 0)} commits"))
    return html_page("OGitSec", __version__, f"{__author__} · {__website__}", "secret and history audit", meta, body,
                     "; ".join(result.get("notes", [])))
