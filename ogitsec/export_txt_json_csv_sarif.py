from __future__ import annotations

from .html_report import result_to_html
import csv
import io
import json
import re
import subprocess
import sys
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .identity import __version__, __website__
from .ansi_colour_system import C, color
from .configuration import CONFIG, _APP_DIR
from .finding_model import _SARIF_LEVEL
from .gitignore_fallback_matcher_used_when_git_is_unavailable import _ROTATION, remediation_text, rule_family
from .scan_orchestrator import risk_label, summarize
from .ui_primitives import err, info, ok, stamp, warn

_CSV_FIELDS = ["severity", "source", "rule_id", "rule", "path", "line", "secret", "entropy",
               "confidence", "commit", "author", "date", "message", "fingerprint", "occurrences",
               "detail"]


def result_to_txt(result: Dict[str, Any]) -> str:
    s = result.get("summary") or summarize(result["findings"])
    lbl, _ = risk_label(s["risk"])
    out = io.StringIO()
    w = out.write
    w("=" * 70 + "\n")
    w(f" OGitSec v{__version__} — Git Secret & History Audit\n")
    w(f" {__website__}  │  generated {result.get('generated', stamp())}\n")
    w("=" * 70 + "\n")
    w(f"Target   : {result['target']}\n")
    r = result.get("repo", {})
    if r.get("is_git"):
        w(f"Repo     : {r.get('root', '')}  branch={r.get('branch', '?')}  head={r.get('head', '?')}"
          f"  commits={r.get('commits', 0)}\n")
    w(f"Modes    : {', '.join(result.get('modes', []))}\n")
    w(f"Risk     : {s['risk']}/100 ({lbl})\n")
    w("Findings : " + str(s["total"]) + "  (" +
      ", ".join(f"{k}={v}" for k, v in s["by_severity"].items()) + ")\n")
    st = result.get("stats", {})
    if st:
        w(f"Scanned  : {st.get('files_scanned', 0)} files, {st.get('lines_scanned', 0)} lines, "
          f"{st.get('duration_s', 0)}s\n")
    for n in result.get("notes", []):
        w(f"Note     : {n}\n")
    for f in result.get("accepted", []):
        w(f"Accepted : {f['rule']} at {f['path']}:{f['line']} fp {f['fingerprint']} (allowlist, not counted)\n")
    w("-" * 70 + "\n")
    for i, f in enumerate(result["findings"], 1):
        loc = f["path"] + (f":{f['line']}" if f["line"] else "")
        w(f"{i:>3}. [{f['severity'].upper()}] {f['rule']} ({f['rule_id']})\n")
        w(f"     location : {loc}   source: {f['source']}\n")
        if f.get("commit"):
            w(f"     commit   : {f['commit']}  {f.get('date', '')}  {f.get('author', '')}\n")
            if f.get("message"):
                w(f"     message  : {f['message'][:100]}\n")
        if f.get("secret"):
            w(f"     secret   : {f['secret']}   entropy={f['entropy']}  confidence={f['confidence']}\n")
        if f.get("detail"):
            w(f"     detail   : {f['detail']}\n")
        if f.get("occurrences", 1) > 1:
            w(f"     seen     : {f['occurrences']} commits\n")
        w(f"     fp       : {f['fingerprint']}\n")
    w("-" * 70 + "\n\n")
    w(remediation_text(result["findings"]) + "\n")
    return out.getvalue()


def result_to_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, default=str)


def result_to_csv(result: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    wr.writeheader()
    for f in result["findings"]:
        wr.writerow(f)
    return buf.getvalue()


def result_to_sarif(result: Dict[str, Any]) -> str:
    """SARIF 2.1.0 — consumable by GitHub code scanning / IDEs."""
    rules_seen: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    results: List[Dict[str, Any]] = []
    for f in result["findings"]:
        rid = f["rule_id"]
        if rid not in rules_seen:
            fam = rule_family(rid)
            help_txt = " ".join(_ROTATION.get(fam, _ROTATION["generic"]))
            rules_seen[rid] = {
                "id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", f["rule"].title()) or rid,
                "shortDescription": {"text": f["rule"]},
                "fullDescription": {"text": f"{f['rule']} detected by OGitSec"},
                "help": {"text": help_txt},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f["severity"], "warning")},
                "properties": {"tags": ["security", "secrets", fam],
                               "security-severity": {"critical": "9.5", "high": "8.0",
                                                     "medium": "5.5", "low": "3.0",
                                                     "info": "1.0"}[f["severity"]]},
            }
        msg = f["rule"]
        if f.get("commit"):
            msg += f" (introduced in {f['commit'][:12]} by {f.get('author', '?')} on {f.get('date', '')[:10]})"
        if f.get("detail"):
            msg += f" — {f['detail']}"
        res: Dict[str, Any] = {
            "ruleId": rid,
            "ruleIndex": list(rules_seen).index(rid),
            "level": _SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": msg},
            "partialFingerprints": {"ogitsec/v1": f["fingerprint"]},
            "properties": {"source": f["source"], "severity": f["severity"],
                           "confidence": f["confidence"], "entropy": f["entropy"]},
        }
        if f.get("path"):
            loc: Dict[str, Any] = {"physicalLocation": {
                "artifactLocation": {"uri": f["path"].replace("\\", "/")}}}
            if f.get("line"):
                loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
            res["locations"] = [loc]
        if f.get("commit"):
            res["properties"]["commit"] = f["commit"]
        results.append(res)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OGitSec", "version": __version__,
                                "informationUri": f"https://{__website__}",
                                "rules": list(rules_seen.values())}},
            "originalUriBaseIds": {"SRCROOT": {"uri": Path(result["target"]).as_uri() + "/"}},
            "results": results,
            "invocations": [{"executionSuccessful": "error" not in result,
                             "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}],
        }],
    }
    return json.dumps(sarif, indent=2)


_FORMATTERS = {"html": (result_to_html, ".html"), "txt": (result_to_txt, ".txt"), "json": (result_to_json, ".json"),
               "csv": (result_to_csv, ".csv"), "sarif": (result_to_sarif, ".sarif.json")}


def clipboard_summary(result: Dict[str, Any]) -> str:
    s = result.get("summary") or summarize(result["findings"])
    lbl, _ = risk_label(s["risk"])
    lines = [f"OGitSec {__version__} — {result['target']}",
             f"Risk {s['risk']}/100 ({lbl}) — {s['total']} findings: " +
             ", ".join(f"{k} {v}" for k, v in s["by_severity"].items() if v)]
    for f in result["findings"][:10]:
        loc = f["path"] + (f":{f['line']}" if f["line"] else "")
        cm = f" @{f['commit'][:8]}" if f.get("commit") else ""
        lines.append(f"- [{f['severity'].upper()}] {f['rule']} — {loc}{cm}")
    if s["total"] > 10:
        lines.append(f"… +{s['total'] - 10} more")
    return "\n".join(lines)


def _safe_name(path: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(path).name or "repo")[:50]


def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)


def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False


def offer_export(result: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser → clipboard."""
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() == "y":
        print()
        print(f"  {color('[1]', C.GREEN)}  TXT")
        print(f"  {color('[2]', C.GREEN)}  CSV")
        print(f"  {color('[3]', C.GREEN)}  JSON")
        print(f"  {color('[4]', C.GREEN)}  SARIF (JSON)")
        print(f"  {color('[5]', C.GREEN)}  HTML")
        fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
        key = {"1": "txt", "2": "csv", "3": "json", "4": "sarif", "5": "html"}.get(fmt, "txt")
        fn, ext = _FORMATTERS[key]
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        base = f"ogitsec-{label or _safe_name(result['target'])}-{ts}"
        offer_save(fn(result), base + ext, ask_first=False)
    offer_clipboard(clipboard_summary(result))


def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
