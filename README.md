<h1 align="center">🦉 OGitSec</h1>

<p align="center"><b>Git Repository Secret & History Auditor</b><br/>
working tree + full commit history · entropy & rule-based secret detection · low false positives</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OGitSec/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — OGitSec reads a repository's files and history; it never rewrites history or pushes. Scan only repositories you own or are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OGitSec is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OGitSec hunts secrets in a Git repository — not just the current working tree,
but the **full commit history** where leaked keys usually hide after a "fix"
commit. It combines signature rules with a Shannon-entropy engine, applies
false-positive heuristics and allow/deny lists, supports a baseline to suppress
known findings, and keeps accepted ones visible.

---

## 💭 Why I built this

Deleting a secret in a new commit doesn't remove it — it's still one `git log -p`
away forever. Auditing for that means scanning every blob in history, not just
`HEAD`, and doing it without drowning in false positives from test fixtures and
base64 assets. I wanted an offline auditor that scans the worktree *and* the
history with entropy + rules, knows how to not cry wolf, and takes a baseline so
re-runs only show what's new — without ever touching the repo. That is OGitSec.

---

## ✨ Features

- Scans **working tree** and **full commit history** (and diffs)
- **Rule-based** secret detection (keys, tokens, private keys, passwords) + **entropy engine**
- **False-positive heuristics**, allow/deny lists, `.gitignore`-aware fallback
- **Baseline** to suppress known findings on re-runs
- Works with or without `git` on PATH (gitignore fallback matcher)
- Severity for every finding and a weighted risk from 0 to 100
- Exports HTML / TXT / JSON / CSV / SARIF; interactive menu + CLI
- **Clear results** — a scan that could not run or found no file is an error, never "clean"

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OGitSec` from the
[v2.0.0 release](https://github.com/owlsecx/OGitSec/releases/tag/v2.0.0):

```bash
chmod +x OGitSec
./OGitSec --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OGitSec.git
cd OGitSec
python3 -m ogitsec --help        # run in place
pip install .                  # or install the `OGitSec` command
```

---

## 🚀 Usage

```bash
OGitSec                                          # interactive menu
OGitSec --path ./repo                            # scan the working tree
OGitSec --path ./repo --history                  # plus full commit history
OGitSec --path ./repo --history-only --json      # history only, JSON output
OGitSec --path ./repo --staged                   # staged changes (pre-commit use)
OGitSec --path ./repo --format sarif -o secrets.sarif --fail-on high
OGitSec --path ./repo --save-baseline before.json
OGitSec --print-hook                             # print a pre-commit hook
OGitSec --list-rules
OGitSec --version
OGitSec --path ./repo --format html -o secrets.html
OGitSec --path ./repo --allowlist allow.txt      # known-good findings, one per line
OGitSec --path ./repo --baseline before.json --new-only --fail-on medium
```

Exit codes: `0` ok, `1` findings at or above `--fail-on`, `2` error or nothing scanned.

### Allowlist

```
fp:6a1f0c9be2d34455a7e1  # one finding, by the fingerprint in the report
path:docs/*
rule:firebase-url
secret:^AKIA[0-9A-Z]{12}DEMO$
commit:1a2b3c4d
```

Accepted findings are not counted but stay listed in every report.

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ogitsec/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OGitSec.desktop
ogitsec/
ogitsec/__init__.py
ogitsec/__main__.py
ogitsec/allowlist_denylist.py
ogitsec/ansi_colour_system.py
ogitsec/baseline.py
ogitsec/cli_mode.py
ogitsec/configuration.py
ogitsec/entropy_engine.py
ogitsec/entry_point.py
ogitsec/html_report.py
ogitsec/htmlkit.py
ogitsec/identity.py
ogitsec/interrupt.py
ogitsec/export_txt_json_csv_sarif.py
ogitsec/false_positive_heuristics.py
ogitsec/finding_model.py
ogitsec/gitignore_fallback_matcher_used_when_git_is_unavailable.py
ogitsec/interactive_modules.py
ogitsec/line_scanner_shared_by_worktree_history_diff.py
ogitsec/menu.py
ogitsec/rendering.py
ogitsec/scan_orchestrator.py
ogitsec/secret_rules.py
ogitsec/ui_primitives.py
```

---

## 🔍 Transparency

OGitSec is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OGitSec/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
