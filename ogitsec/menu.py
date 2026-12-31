from __future__ import annotations

import os
import sys
import time
import traceback

from . import ansi_colour_system as ui
from .identity import __website__
from .ansi_colour_system import C, clear, color, pause, terminal_width
from .interactive_modules import module_about, module_allowlist, module_baseline, module_diff, module_entropy, module_full, module_history, module_hook, module_hygiene, module_remediation, module_settings, module_worktree
from .line_scanner_shared_by_worktree_history_diff import git_available
from .ui_primitives import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "worktree + history + hygiene"),
    ("2",  C.GREEN,   "Working-Tree Scan",   "files on disk, .gitignore aware"),
    ("3",  C.CYAN,    "History Scan",        "every commit: hash, author, date, path"),
    ("4",  C.CYAN,    "Staged / Diff Scan",  "pre-commit check of pending changes"),
    ("5",  C.CYAN,    "Git Hygiene",         ".env, keys, big blobs, remote creds"),
    ("6",  C.BLUE,    "Entropy Tester",      "test a string against rules & entropy"),
    ("7",  C.MAGENTA, "Remediation",         "rotation steps, filter-repo / BFG guide"),
    ("8",  C.MAGENTA, "Baseline / Diff",     "fingerprint snapshot, new findings only"),
    ("9",  C.MAGENTA, "Allow / Deny Lists",  "suppress false positives, custom rules"),
    ("10", C.BLUE,    "Pre-commit Hook",     "hook script & CI usage"),
    ("S",  C.YELLOW,  "Settings",            "depth, timeouts, entropy, masking ..."),
    ("A",  C.YELLOW,  "About",               "version & coverage"),
    ("X",  C.RED,     "Exit",                ""),
]


_DISPATCH = {
    "1":  module_full,
    "2":  module_worktree,
    "3":  module_history,
    "4":  module_diff,
    "5":  module_hygiene,
    "6":  module_entropy,
    "7":  module_remediation,
    "8":  module_baseline,
    "9":  module_allowlist,
    "10": module_hook,
    "S":  module_settings,
    "A":  module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        if not git_available():
            warn("git not found on PATH — filesystem scanning only.")
            print()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "X"
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:
                err(f"Unexpected error: {e}")
                if os.environ.get("OGITSEC_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
