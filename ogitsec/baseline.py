from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Optional

from .identity import __version__
from .configuration import _BASELINE_DIR
from .finding_model import sha
from .ui_primitives import err, stamp

def _repo_slug(path: str) -> str:
    p = Path(path).expanduser().resolve()
    return re.sub(r"[^A-Za-z0-9._-]", "_", p.name or "root")[:40] + "-" + sha(str(p), 8)


def default_baseline_path(path: str) -> Path:
    return _BASELINE_DIR / f"{_repo_slug(path)}.json"


def save_baseline(result: Dict[str, Any], out: Optional[str] = None) -> Optional[Path]:
    p = Path(out).expanduser() if out else default_baseline_path(result["target"])
    data = {
        "tool": "OGitSec", "version": __version__, "created": stamp(),
        "target": result["target"],
        "fingerprints": sorted(set(f["fingerprint"] for f in result["findings"])),
        "findings": [{k: f[k] for k in ("fingerprint", "rule_id", "severity", "path",
                                         "line", "source", "commit")}
                     for f in result["findings"]],
    }
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return p
    except OSError as e:
        err(f"Cannot write baseline: {e}")
        return None


def load_baseline(path: str) -> Optional[Dict[str, Any]]:
    p = Path(path).expanduser()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        err(f"Cannot read baseline {p}: {e}")
        return None
    if isinstance(data, list):
        data = {"fingerprints": [str(x) for x in data]}
    if not isinstance(data, dict) or "fingerprints" not in data:
        err("Baseline file has no 'fingerprints' list.")
        return None
    return data


def diff_baseline(base: Dict[str, Any], result: Dict[str, Any]) -> Dict[str, Any]:
    old = set(base.get("fingerprints", []))
    cur = {f["fingerprint"]: f for f in result["findings"]}
    new = [f for fp, f in cur.items() if fp not in old]
    fixed_fps = sorted(old - set(cur))
    fixed_meta = {f.get("fingerprint"): f for f in base.get("findings", []) if isinstance(f, dict)}
    return {
        "baseline_created": base.get("created", "?"),
        "new": new,
        "fixed": [fixed_meta.get(fp, {"fingerprint": fp}) for fp in fixed_fps],
        "unchanged": len(set(cur) & old),
    }
