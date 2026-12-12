from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Tuple

from .ui_primitives import err

_APP_DIR        = Path.home() / "OGitSec"


_CONFIG_FILE    = _APP_DIR / "config.json"


_BASELINE_DIR   = _APP_DIR / "baselines"


_ALLOWLIST_FILE = _APP_DIR / "allowlist.txt"


_DENYLIST_FILE  = _APP_DIR / "denylist.txt"


_DEFAULT_CONFIG: Dict[str, Any] = {
    "history_depth":      500,
    "git_timeout":        120.0,
    "max_file_kb":        2048,
    "max_history_mb":     256,
    "large_blob_kb":      5120,
    "entropy_b64":        4.3,
    "entropy_hex":        3.0,
    "min_secret_len":     16,
    "respect_gitignore":  True,
    "scan_entropy":       True,
    "skip_fixtures":      True,
    "mask_secrets":       True,
    "all_refs":           True,
    "allowlist_file":     str(_ALLOWLIST_FILE),
    "denylist_file":      str(_DENYLIST_FILE),
    "save_dir":           str(_APP_DIR),
    "clipboard":          True,
}


_CONFIG_LIMITS: Dict[str, Tuple[float, float]] = {
    "history_depth":  (1, 1_000_000),
    "git_timeout":    (5, 3600),
    "max_file_kb":    (1, 1_048_576),
    "max_history_mb": (1, 8192),
    "large_blob_kb":  (1, 10_485_760),
    "entropy_b64":    (2.0, 6.0),
    "entropy_hex":    (1.5, 4.0),
    "min_secret_len": (6, 256),
}


def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int) \
                            and not isinstance(v, bool):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False


CONFIG: Dict[str, Any] = load_config()
