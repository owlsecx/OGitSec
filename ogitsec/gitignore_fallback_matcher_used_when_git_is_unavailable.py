from __future__ import annotations

import fnmatch
import os
import re
import subprocess
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .configuration import CONFIG
from .false_positive_heuristics import _SKIP_PATH
from .finding_model import _SEV_RANK, make_finding
from .line_scanner_shared_by_worktree_history_diff import GitError, ScanContext, _GIT_BIN, _git_env, find_repo_root, git_available, git_dir, git_stream, run_git, scan_line, scan_text
from .secret_rules import BUILTIN_RULES, _I
from .ui_primitives import progress_bar

class GitIgnore:
    """Minimal .gitignore semantics: globs, dir-only '/', anchors, negation."""
    def __init__(self) -> None:
        self.rules: List[Tuple[str, str, bool, bool, bool]] = []  # base, pat, neg, dir, anchored

    def add_file(self, base: str, path: Path) -> None:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        for raw in lines:
            ln = raw.rstrip()
            if not ln or ln.startswith("#"):
                continue
            neg = ln.startswith("!")
            if neg:
                ln = ln[1:]
            dir_only = ln.endswith("/")
            ln = ln.rstrip("/")
            anchored = "/" in ln
            ln = ln.lstrip("/")
            if ln:
                self.rules.append((base, ln, neg, dir_only, anchored))

    def ignored(self, rel: str, is_dir: bool) -> bool:
        result = False
        for base, pat, neg, dir_only, anchored in self.rules:
            if base and not (rel == base or rel.startswith(base + "/")):
                continue
            sub = rel[len(base) + 1:] if base else rel
            if dir_only and not is_dir:
                continue
            if anchored:
                hit = fnmatch.fnmatch(sub, pat) or fnmatch.fnmatch(sub, pat + "/*")
            else:
                hit = fnmatch.fnmatch(os.path.basename(sub), pat)
            if hit:
                result = not neg
        return result


_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
              ".tox", ".mypy_cache", ".pytest_cache", ".idea", ".gradle", "dist",
              "build", ".next", ".cache", "vendor", "bower_components", ".terraform"}


_BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".pdf", ".zip",
               ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".class",
               ".so", ".dll", ".exe", ".bin", ".o", ".a", ".pyc", ".woff", ".woff2",
               ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav",
               ".iso", ".dmg", ".sqlite", ".db", ".psd", ".svgz"}


def is_binary_bytes(chunk: bytes) -> bool:
    if b"\x00" in chunk:
        return True
    if not chunk:
        return False
    text_chars = bytes(range(32, 127)) + b"\n\r\t\f\b"
    nontext = chunk.translate(None, text_chars)
    return len(nontext) / len(chunk) > 0.30 and not _looks_utf8(chunk)


def _looks_utf8(chunk: bytes) -> bool:
    try:
        chunk.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def list_worktree_files(root: str, respect_gitignore: bool,
                        ctx: Optional[ScanContext] = None) -> List[str]:
    """Return relative file paths to scan."""
    rootp = Path(root)
    if respect_gitignore and git_available() and find_repo_root(root):
        try:
            out = run_git(root, ["ls-files", "-z", "--cached", "--others",
                                 "--exclude-standard"], timeout=60)
            files = [f for f in out.split("\0") if f]
            return [f for f in files if (rootp / f).is_file() and not (rootp / f).is_symlink()]
        except GitError as e:
            if ctx:
                ctx.notes.append(f"git ls-files failed ({e}); walking filesystem")
    gi = GitIgnore()
    result: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        if respect_gitignore and ".gitignore" in filenames:
            gi.add_file(rel_dir, Path(dirpath) / ".gitignore")
        keep = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if d in _SKIP_DIRS or os.path.islink(os.path.join(dirpath, d)):
                continue
            if respect_gitignore and gi.ignored(rel, True):
                continue
            keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            rel = f"{rel_dir}/{fn}" if rel_dir else fn
            full = os.path.join(dirpath, fn)
            if os.path.islink(full):
                continue
            if respect_gitignore and gi.ignored(rel, False):
                continue
            result.append(rel)
    return result


def scan_worktree(path: str, respect_gitignore: Optional[bool] = None,
                  ctx: Optional[ScanContext] = None, live: bool = False) -> Tuple[List[Dict[str, Any]], ScanContext]:
    ctx = ctx or ScanContext()
    rg = CONFIG.get("respect_gitignore", True) if respect_gitignore is None else respect_gitignore
    root = str(Path(path).expanduser().resolve())
    findings: List[Dict[str, Any]] = []
    if Path(root).is_file():
        files = [os.path.basename(root)]
        root = str(Path(root).parent)
    else:
        files = list_worktree_files(root, rg, ctx)
    max_bytes = int(CONFIG.get("max_file_kb", 2048)) * 1024
    total = len(files)
    for i, rel in enumerate(files, 1):
        if live and (i % 25 == 0 or i == total):
            sys.stdout.write("\r" + progress_bar(i, total, label=rel[-30:].ljust(30)))
            sys.stdout.flush()
        if ctx.allow.path_allowed(rel):
            ctx.skipped["allowlisted path"] += 1
            continue
        if _SKIP_PATH.search("/" + rel):
            ctx.skipped["lockfile/minified"] += 1
            continue
        full = Path(root) / rel
        if full.suffix.lower() in _BINARY_EXT:
            ctx.skipped["binary extension"] += 1
            continue
        try:
            size = full.stat().st_size
            if size > max_bytes:
                ctx.skipped["too large"] += 1
                continue
            with open(full, "rb") as fh:
                data = fh.read(max_bytes)
        except (OSError, ValueError):
            ctx.skipped["unreadable"] += 1
            continue
        if is_binary_bytes(data[:8192]):
            ctx.skipped["binary content"] += 1
            continue
        text = data.decode("utf-8", "replace")
        ctx.files_scanned += 1
        ctx.bytes_scanned += len(data)
        findings.extend(scan_text(ctx, text, rel, "worktree"))
    if live and total:
        print()
    return findings, ctx


_COMMIT_MARK = "\x1eOGITSEC-COMMIT\x1f"


_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _unquote_git_path(p: str) -> str:
    p = p.strip()
    if p.startswith('"') and p.endswith('"'):
        try:
            return bytes(p[1:-1], "utf-8").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")
        except (UnicodeDecodeError, UnicodeEncodeError):
            return p[1:-1]
    return p


def parse_patch_stream(lines: Iterable[str], ctx: ScanContext, source: str,
                       live: bool = False, depth_hint: int = 0) -> List[Dict[str, Any]]:
    """Scan added lines of a unified diff stream with optional commit headers."""
    findings: List[Dict[str, Any]] = []
    commit = author = date = subject = ""
    path = ""
    new_line = left = 0                          # left: added lines still to come in this hunk
    commits_seen = 0
    skip_file = False
    for ln in lines:
        if ln.startswith(_COMMIT_MARK):
            parts = ln[len(_COMMIT_MARK):].split("\x1f")
            parts += [""] * (5 - len(parts))
            commit, author, email, date, subject = parts[:5]
            author = f"{author} <{email}>" if email else author
            commits_seen += 1
            path = ""
            if live and commits_seen % 10 == 0:
                sys.stdout.write("\r" + progress_bar(commits_seen, max(depth_hint, commits_seen),
                                                     label=f"{commits_seen} commits"))
                sys.stdout.flush()
            continue
        if ln.startswith("diff --git "):
            path = ""
            skip_file = False
            left = 0
            continue
        if not left and ln.startswith("+++ "):
            tgt = ln[4:]
            if tgt.strip() == "/dev/null":
                path = ""
                skip_file = True
                continue
            tgt = _unquote_git_path(tgt)
            path = tgt[2:] if tgt.startswith("b/") else tgt
            skip_file = bool(_SKIP_PATH.search("/" + path)) or \
                Path(path).suffix.lower() in _BINARY_EXT or ctx.allow.path_allowed(path)
            if not skip_file:
                ctx.files_scanned += 1
            continue
        if ln.startswith("--- ") or ln.startswith("index ") or ln.startswith("Binary files"):
            continue
        m = _HUNK_RE.match(ln)
        if m:
            new_line = int(m.group(1))
            left = int(m.group(2) or 1)
            continue
        if ln.startswith("+"):
            left = max(0, left - 1)
            if path and not skip_file:
                ctx.bytes_scanned += len(ln)
                findings.extend(scan_line(ctx, ln[1:], path, new_line, source,
                                          commit, author, date, subject))
            new_line += 1
        elif ln.startswith(" "):
            new_line += 1
    if live and commits_seen:
        sys.stdout.write("\r" + progress_bar(commits_seen, commits_seen,
                                             label=f"{commits_seen} commits") + "\n")
    if source == "history":
        ctx.notes.append(f"{commits_seen} commit(s) walked")
    return findings


def dedupe_history(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collapse repeated (rule, path, secret) keeping the oldest introduction."""
    by_fp: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
    for f in findings:
        fp = f["fingerprint"]
        if fp in by_fp:
            cur = by_fp[fp]
            cur["occurrences"] += 1
            if f.get("date", "") and f["date"] < cur.get("date", "~"):
                keep_occ = cur["occurrences"]
                by_fp[fp] = dict(f, occurrences=keep_occ)
        else:
            by_fp[fp] = dict(f)
    return list(by_fp.values())


def scan_history(path: str, depth: Optional[int] = None, ctx: Optional[ScanContext] = None,
                 live: bool = False, all_refs: Optional[bool] = None,
                 since: str = "") -> Tuple[List[Dict[str, Any]], ScanContext]:
    ctx = ctx or ScanContext()
    if not git_available():
        ctx.failed.append("git not installed — history scan skipped")
        return [], ctx
    root = find_repo_root(path)
    if not root:
        ctx.failed.append("not a git repository — history scan skipped")
        return [], ctx
    n = int(depth if depth is not None else CONFIG.get("history_depth", 500))
    refs = CONFIG.get("all_refs", True) if all_refs is None else all_refs
    fmt = f"--format={_COMMIT_MARK}%H%x1f%an%x1f%ae%x1f%aI%x1f%s"
    args = ["log", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
            "--first-parent" if not refs else "--full-history",
            f"--max-count={max(1, n)}", fmt, "--diff-filter=AMRC"]
    if refs:
        args.insert(1, "--all")
    if since:
        args.append(f"--since={since}")
    findings: List[Dict[str, Any]] = []
    try:
        findings = parse_patch_stream(git_stream(root, args), ctx, "history", live, n)
    except GitError as e:
        ctx.notes.append(str(e))
    except Exception as e:  # never crash on odd repos
        ctx.notes.append(f"history parse error: {e}")
    return dedupe_history(findings), ctx


def history_secret_grep(path: str, needle: str, depth: Optional[int] = None) -> List[Dict[str, str]]:
    """Find which commits contain a literal string (git log -S pickaxe)."""
    root = find_repo_root(path)
    if not root or not git_available() or not needle:
        return []
    n = int(depth if depth is not None else CONFIG.get("history_depth", 500))
    try:
        out = run_git(root, ["log", "--all", f"--max-count={n}", "-S", needle,
                             "--format=%H%x1f%an%x1f%aI%x1f%s", "--name-only"])
    except GitError:
        return []
    rows: List[Dict[str, str]] = []
    cur: Optional[Dict[str, str]] = None
    for ln in out.splitlines():
        if "\x1f" in ln:
            h, a, d, s = (ln.split("\x1f") + ["", "", "", ""])[:4]
            cur = {"commit": h, "author": a, "date": d, "subject": s, "files": ""}
            rows.append(cur)
        elif ln.strip() and cur is not None:
            cur["files"] = (cur["files"] + ", " + ln.strip()).strip(", ")
    return rows


def grep_head(path: str, pattern: str) -> List[Tuple[str, int, str]]:
    """`git grep` the current HEAD tree for a regex (fast spot-check)."""
    root = find_repo_root(path)
    if not root or not git_available():
        return []
    try:
        out = run_git(root, ["grep", "-n", "-I", "-E", "-e", pattern, "HEAD", "--"],
                      check=False, timeout=60)
    except GitError:
        return []
    res: List[Tuple[str, int, str]] = []
    for ln in out.splitlines()[:500]:
        parts = ln.split(":", 3)
        if len(parts) == 4 and parts[2].isdigit():
            res.append((parts[1], int(parts[2]), parts[3]))
    return res


def scan_diff(path: str, staged: bool = True, unstaged: bool = False,
              ctx: Optional[ScanContext] = None) -> Tuple[List[Dict[str, Any]], ScanContext]:
    ctx = ctx or ScanContext()
    if not git_available():
        ctx.failed.append("git not installed — diff scan skipped")
        return [], ctx
    root = find_repo_root(path)
    if not root:
        ctx.failed.append("not a git repository — diff scan skipped")
        return [], ctx
    findings: List[Dict[str, Any]] = []
    base = ["diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--diff-filter=ACMR"]
    jobs = []
    if staged:
        jobs.append(("staged", base[:1] + ["--cached"] + base[1:]))
    if unstaged:
        jobs.append(("unstaged", base))
    for src, args in jobs:
        try:
            out = run_git(root, args)
            found = parse_patch_stream(out.splitlines(), ctx, src)
            findings.extend(found)
            if not out.strip():
                ctx.notes.append(f"no {src} changes")
        except GitError as e:
            ctx.failed.append(f"{src} diff failed: {e}")
    return findings, ctx


def staged_files(path: str) -> List[str]:
    root = find_repo_root(path)
    if not root or not git_available():
        return []
    try:
        out = run_git(root, ["diff", "--cached", "--name-only", "-z"])
        return [f for f in out.split("\0") if f]
    except GitError:
        return []


_SENSITIVE_FILES: List[Tuple[str, str, str]] = [
    (".env",                 "high",     "dotenv file with runtime secrets"),
    (".env.*",               "high",     "environment-specific dotenv file"),
    ("*.env",                "medium",   "env file"),
    ("id_rsa",               "critical", "SSH RSA private key"),
    ("id_dsa",               "critical", "SSH DSA private key"),
    ("id_ecdsa",             "critical", "SSH ECDSA private key"),
    ("id_ed25519",           "critical", "SSH Ed25519 private key"),
    ("*.pem",                "high",     "PEM certificate / key bundle"),
    ("*.key",                "high",     "private key file"),
    ("*.p12",                "critical", "PKCS#12 keystore"),
    ("*.pfx",                "critical", "PKCS#12 keystore"),
    ("*.jks",                "high",     "Java keystore"),
    ("*.keystore",           "high",     "Android / Java keystore"),
    ("*.kdbx",               "critical", "KeePass database"),
    ("*.ovpn",               "medium",   "OpenVPN profile (may embed keys)"),
    ("*.tfstate",            "high",     "Terraform state (contains secrets in clear)"),
    ("*.tfstate.backup",     "high",     "Terraform state backup"),
    ("*.tfvars",             "medium",   "Terraform variables"),
    ("credentials",          "high",     "cloud CLI credentials file"),
    ("credentials.json",     "high",     "OAuth / service account credentials"),
    ("client_secret*.json",  "high",     "Google OAuth client secret"),
    ("service-account*.json","high",     "GCP service-account key"),
    (".npmrc",               "medium",   "npm config (may hold _authToken)"),
    (".pypirc",              "high",     "PyPI upload credentials"),
    (".netrc",               "critical", "netrc plaintext passwords"),
    (".git-credentials",     "critical", "git credential store (plaintext)"),
    (".htpasswd",            "high",     "Apache password hashes"),
    (".pgpass",              "high",     "PostgreSQL password file"),
    (".my.cnf",              "medium",   "MySQL client config"),
    ("secrets.yml",          "high",     "secrets YAML"),
    ("secrets.yaml",         "high",     "secrets YAML"),
    ("secrets.json",         "high",     "secrets JSON"),
    ("wp-config.php",        "medium",   "WordPress config (DB password, salts)"),
    ("*.sqlite",             "low",      "database file"),
    ("*.sql",                "low",      "SQL dump (may contain user data)"),
    ("shadow",               "critical", "Unix shadow password file"),
    (".bash_history",        "high",     "shell history"),
    (".zsh_history",         "high",     "shell history"),
    ("docker-compose.override.yml", "low", "local compose override"),
]


_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tmpl", ".defaults")


_RECOMMENDED_IGNORES: List[Tuple[str, str]] = [
    (".env",       ".env"),
    (".env.*",     ".env.local"),
    ("*.pem",      "server.pem"),
    ("*.key",      "server.key"),
    ("*.p12",      "cert.p12"),
    ("id_rsa",     "id_rsa"),
    ("*.tfstate",  "terraform.tfstate"),
    (".netrc",     ".netrc"),
    ("*.kdbx",     "vault.kdbx"),
]


def _match_sensitive(rel: str) -> Optional[Tuple[str, str, str]]:
    base = os.path.basename(rel)
    low = base.lower()
    if low.endswith(_TEMPLATE_SUFFIXES):
        return None
    for glob, sevr, desc in _SENSITIVE_FILES:
        if fnmatch.fnmatch(low, glob.lower()):
            return glob, sevr, desc
    return None


def _hyg(check: str, title: str, severity: str, path: str = "", detail: str = "",
         commit: str = "", date: str = "", author: str = "") -> Dict[str, Any]:
    f = make_finding("hygiene", f"hygiene-{check}", title, severity, path, 0, "",
                     detail, 0.0, "high", commit, author, date, "", detail)
    return f


def _remote_url_creds(url: str) -> Optional[str]:
    m = re.match(r"^[a-z][a-z0-9+.\-]*://([^/@\s]+)@", url, _I)
    if not m:
        return None
    userinfo = m.group(1)
    if ":" in userinfo:
        return "username:password"
    if re.fullmatch(r"(?:ghp_|gho_|github_pat_|glpat-|x-access-token)[\w\-]*", userinfo) or \
            len(userinfo) >= 30:
        return "token as username"
    return None


def check_git_config(root: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    gd = git_dir(root)
    if not gd:
        return out
    cfg = gd / "config"
    try:
        text = cfg.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    section_name = ""
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("["):
            section_name = s
            continue
        m = re.match(r"(?:url|pushurl)\s*=\s*(\S+)", s, _I)
        if m:
            kind = _remote_url_creds(m.group(1))
            if kind:
                red = re.sub(r"//[^@/]+@", "//***:***@", m.group(1))
                out.append(_hyg("remote-credentials", "Credentials embedded in git remote URL",
                                "critical", ".git/config",
                                f"{section_name} {red} ({kind}) — stored in plaintext; "
                                f"use a credential helper or SSH keys"))
        m = re.match(r"helper\s*=\s*(.+)", s, _I)
        if m and section_name.lower().startswith("[credential") and \
                m.group(1).strip().split()[0] in ("store", "store\t"):
            out.append(_hyg("credential-store", "Plaintext credential helper 'store' configured",
                            "medium", ".git/config",
                            "credential.helper=store writes passwords to ~/.git-credentials in "
                            "clear text; prefer 'cache', libsecret, osxkeychain or manager"))
        if re.match(r"extraheader\s*=\s*.*(?:authorization|bearer|basic)", s, _I):
            out.append(_hyg("extraheader", "Auth header persisted in git config",
                            "high", ".git/config",
                            f"{section_name} http.extraheader carries an Authorization header "
                            f"(common CI leftover from actions/checkout)"))
    return out


def check_gitignore(root: str, tracked: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    gi_path = Path(root) / ".gitignore"
    if not gi_path.exists():
        out.append(_hyg("no-gitignore", "Repository has no .gitignore", "low", ".gitignore",
                        "Add a .gitignore covering secrets (.env, *.pem, *.key, *.tfstate ...)"))
    missing: List[str] = []
    if git_available() and find_repo_root(root):
        for pat, sample in _RECOMMENDED_IGNORES:
            try:
                rc = subprocess.run([_GIT_BIN or "git", "-C", root, "check-ignore", "-q",
                                     "--no-index", sample], capture_output=True, timeout=10,
                                    env=_git_env()).returncode
                if rc != 0:
                    missing.append(pat)
            except (OSError, subprocess.SubprocessError):
                continue
    else:
        gi = GitIgnore()
        if gi_path.exists():
            gi.add_file("", gi_path)
        missing = [pat for pat, sample in _RECOMMENDED_IGNORES if not gi.ignored(sample, False)]
    if missing:
        out.append(_hyg("gitignore-gaps", "Common secret files not covered by .gitignore",
                        "low", ".gitignore", "Missing: " + ", ".join(missing)))
    return out


def check_tracked_sensitive(tracked: List[str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for rel in tracked:
        hit = _match_sensitive(rel)
        if hit:
            glob, sevr, desc = hit
            out.append(_hyg("sensitive-file", f"Sensitive file tracked: {os.path.basename(rel)}",
                            sevr, rel, f"{desc} (matches '{glob}') — remove from index and rotate"))
    return out


def check_history_sensitive(root: str, depth: int) -> List[Dict[str, Any]]:
    """Sensitive files that were ever added in history (even if deleted later)."""
    out: List[Dict[str, Any]] = []
    try:
        lines = git_stream(root, ["log", "--all", f"--max-count={depth}", "--diff-filter=A",
                                  "--name-only", "--format=\x1e%H\x1f%aI\x1f%an"])
        commit = date = author = ""
        seen: set = set()
        for ln in lines:
            if ln.startswith("\x1e"):
                commit, date, author = (ln[1:].split("\x1f") + ["", "", ""])[:3]
                continue
            rel = ln.strip()
            if not rel or rel in seen:
                continue
            hit = _match_sensitive(rel)
            if hit:
                seen.add(rel)
                exists = (Path(root) / rel).exists()
                state = "still present" if exists else "deleted later but REMAINS IN HISTORY"
                out.append(_hyg("history-sensitive-file",
                                f"Sensitive file added in history: {os.path.basename(rel)}",
                                hit[1], rel, f"{hit[2]} — {state}", commit, date, author))
    except GitError:
        pass
    return out


def check_large_blobs(root: str, limit_kb: int, max_report: int = 25) -> List[Dict[str, Any]]:
    """Find big blobs anywhere in history via rev-list + cat-file batch-check."""
    out: List[Dict[str, Any]] = []
    try:
        objs = run_git(root, ["rev-list", "--objects", "--all"], timeout=CONFIG.get("git_timeout", 120.0))
    except GitError:
        return out
    paths: Dict[str, str] = {}
    for ln in objs.splitlines():
        sha_, _, p = ln.partition(" ")
        if p:
            paths.setdefault(sha_, p)
    if not paths:
        return out
    try:
        proc = subprocess.run([_GIT_BIN or "git", "-C", root, "cat-file",
                               "--batch-check=%(objecttype) %(objectname) %(objectsize)"],
                              input="\n".join(paths.keys()).encode(), capture_output=True,
                              timeout=float(CONFIG.get("git_timeout", 120.0)), env=_git_env())
    except (OSError, subprocess.SubprocessError):
        return out
    big: List[Tuple[int, str, str]] = []
    for ln in proc.stdout.decode("utf-8", "replace").splitlines():
        parts = ln.split()
        if len(parts) == 3 and parts[0] == "blob" and parts[2].isdigit():
            size = int(parts[2])
            if size >= limit_kb * 1024:
                big.append((size, parts[1], paths.get(parts[1], "?")))
    big.sort(reverse=True)
    for size, sha_, p in big[:max_report]:
        out.append(_hyg("large-blob", f"Large blob in history ({size / 1048576:.1f} MB)",
                        "low", p, f"blob {sha_[:12]} — bloats clones; consider Git LFS or "
                        f"git filter-repo --strip-blobs-bigger-than"))
    if len(big) > max_report:
        out.append(_hyg("large-blob-more", f"{len(big) - max_report} more large blobs", "info", "",
                        "raise large_blob_kb or inspect with git rev-list --objects --all"))
    return out


def check_hooks(root: str) -> List[Dict[str, Any]]:
    gd = git_dir(root)
    if not gd:
        return []
    hooks = gd / "hooks"
    active = [h.name for h in hooks.glob("*") if h.is_file() and not h.name.endswith(".sample")] \
        if hooks.is_dir() else []
    if "pre-commit" not in active and not (Path(root) / ".pre-commit-config.yaml").exists():
        return [_hyg("no-precommit", "No pre-commit secret gate installed", "info", ".git/hooks",
                     "Install a pre-commit hook: OGitSec --print-hook > .git/hooks/pre-commit")]
    return []


def scan_hygiene(path: str, depth: Optional[int] = None,
                 ctx: Optional[ScanContext] = None) -> Tuple[List[Dict[str, Any]], ScanContext]:
    ctx = ctx or ScanContext()
    findings: List[Dict[str, Any]] = []
    root = find_repo_root(path)
    target = str(Path(path).expanduser().resolve())
    if not root:
        ctx.notes.append("not a git repository — hygiene limited to filesystem checks")
        files = list_worktree_files(target, False, ctx)
        findings.extend(check_tracked_sensitive(files))
        return findings, ctx
    n = int(depth if depth is not None else CONFIG.get("history_depth", 500))
    findings.extend(check_git_config(root))
    tracked: List[str] = []
    if git_available():
        try:
            tracked = [t for t in run_git(root, ["ls-files", "-z"]).split("\0") if t]
        except GitError as e:
            ctx.notes.append(f"ls-files failed: {e}")
        findings.extend(check_tracked_sensitive(tracked))
        hist = check_history_sensitive(root, n)
        tracked_set = set(tracked)
        findings.extend(h for h in hist if h["path"] not in tracked_set)
        findings.extend(check_large_blobs(root, int(CONFIG.get("large_blob_kb", 5120))))
    else:
        ctx.notes.append("git not installed — tracked-file / history hygiene skipped")
        findings.extend(check_tracked_sensitive(list_worktree_files(root, True, ctx)))
    findings.extend(check_gitignore(root, tracked))
    findings.extend(check_hooks(root))
    return [f for f in findings if not ctx.accept(f)], ctx


_ROTATION: Dict[str, List[str]] = {
    "aws": [
        "IAM console → Users → Security credentials → Create a new access key.",
        "Deploy the new key, then *deactivate* the leaked key and watch CloudTrail.",
        "Delete the old key: aws iam delete-access-key --access-key-id <AKIA...>",
        "Review CloudTrail for API calls from unknown IPs since the leak date.",
        "Prefer IAM roles / SSO / OIDC federation over long-lived keys.",
    ],
    "github": [
        "github.com → Settings → Developer settings → Tokens → Revoke the token.",
        "Check Settings → Security log and org audit log for token usage.",
        "Recreate with fine-grained scope and expiry; store it in Actions secrets.",
        "GitHub secret scanning may have auto-revoked it — verify anyway.",
    ],
    "gitlab": [
        "GitLab → Preferences → Access Tokens → Revoke.",
        "Review audit events; reset runner registration tokens if exposed.",
    ],
    "slack": [
        "api.slack.com/apps → your app → OAuth & Permissions → Rotate / revoke token.",
        "For webhooks: delete the incoming webhook and create a new one.",
        "Review workspace access logs.",
    ],
    "stripe": [
        "Dashboard → Developers → API keys → Roll key (choose expiry for old key).",
        "Rotate webhook signing secrets under Developers → Webhooks.",
        "Use restricted keys (rk_) with minimum permissions.",
    ],
    "google": [
        "Cloud Console → APIs & Services → Credentials → Regenerate / delete the key.",
        "Add API restrictions (HTTP referrer / IP / API list) to new keys.",
        "Service accounts: IAM → Service Accounts → Keys → delete key; prefer Workload Identity.",
    ],
    "azure": [
        "Storage account → Access keys → Rotate key1/key2.",
        "Entra ID → App registrations → Certificates & secrets → delete secret.",
        "Regenerate SAS tokens / revoke stored access policies.",
    ],
    "privkey": [
        "Treat the key pair as compromised — generate a new key pair.",
        "Remove the old public key from authorized_keys / servers / deploy keys.",
        "Reissue TLS certificates signed with the leaked key and revoke the old cert.",
        "For PGP: publish a revocation certificate.",
    ],
    "jwt": [
        "If long-lived: rotate the signing key so the token no longer validates.",
        "Revoke sessions / refresh tokens for the affected subject.",
    ],
    "url": [
        "Change the password for the account embedded in the URL.",
        "Move credentials to environment variables or a secret manager.",
    ],
    "database": [
        "Change the database user's password (ALTER USER ... PASSWORD ...).",
        "Restrict network access to the DB; audit connection logs.",
        "Load DSN credentials from environment / vault at runtime.",
    ],
    "registry": [
        "Revoke the package-registry token (npm / PyPI / Docker Hub / RubyGems).",
        "Audit recently published package versions for tampering.",
        "Use OIDC trusted publishing from CI where available.",
    ],
    "twilio": [
        "Twilio Console → API keys → delete key; rotate Auth Token (primary/secondary).",
    ],
    "generic": [
        "Revoke / rotate the credential at the issuing service immediately.",
        "Replace the literal with an environment variable or secret-manager lookup.",
        "Audit the service's access logs for misuse since the commit date.",
    ],
}


def rule_family(rule_id: str) -> str:
    for r in BUILTIN_RULES:
        if r.id == rule_id:
            return r.family
    if rule_id.startswith("hygiene-"):
        return "hygiene"
    return "generic"


def history_purge_guide(paths: List[str], secrets_present: bool = True) -> str:
    """Return text guidance for rewriting history. Never executed by OGitSec."""
    plist = sorted(set(p for p in paths if p))[:20]
    path_args = " ".join(f"--path '{p}'" for p in plist) or "--path <file>"
    lines = [
        "HISTORY CLEAN-UP GUIDE  (OGitSec never runs these — review before use)",
        "─" * 66,
        "0. ROTATE FIRST. Rewriting history does not un-leak a secret: clones,",
        "   forks, CI caches and PR refs keep old objects. Rotation is mandatory.",
        "",
        "1. Coordinate: announce a freeze, ensure everyone has pushed.",
        "   Make a mirror backup:  git clone --mirror <url> repo-backup.git",
        "",
        "2a. git-filter-repo (recommended — pip install git-filter-repo):",
        f"    git filter-repo --invert-paths {path_args}",
        "    # replace literal secrets everywhere instead of deleting files:",
        "    printf 'LEAKED_VALUE==>***REMOVED***\\n' > replacements.txt",
        "    git filter-repo --replace-text replacements.txt",
        "",
        "2b. BFG Repo-Cleaner (java -jar bfg.jar):",
        "    bfg --delete-files '{" + ",".join(os.path.basename(p) for p in plist[:5]) + "}' repo.git"
        if plist else "    bfg --delete-files <filename> repo.git",
        "    bfg --replace-text replacements.txt repo.git",
        "    cd repo.git && git reflog expire --expire=now --all && git gc --prune=now --aggressive",
        "",
        "3. Force-push all refs:  git push --force --all && git push --force --tags",
        "4. Ask collaborators to re-clone (do NOT merge old branches back).",
        "5. GitHub/GitLab: contact support to purge cached views & PR refs;",
        "   delete forks you control; invalidate CI caches/artifacts.",
        "6. Add a pre-commit gate:  OGitSec --print-hook > .git/hooks/pre-commit",
    ]
    if not secrets_present:
        lines.insert(2, "   (no secret findings — guide shown for reference)")
    return "\n".join(lines)


def remediation_text(findings: List[Dict[str, Any]]) -> str:
    fams: "OrderedDict[str, List[Dict[str, Any]]]" = OrderedDict()
    for f in sorted(findings, key=lambda x: -_SEV_RANK.get(x["severity"], 0)):
        fam = rule_family(f["rule_id"])
        fams.setdefault(fam, []).append(f)
    out: List[str] = ["OGitSec — REMEDIATION PLAN", "═" * 66, ""]
    if not findings:
        out.append("No findings — nothing to rotate. Keep the pre-commit gate enabled.")
        return "\n".join(out)
    step = 1
    for fam, items in fams.items():
        if fam == "hygiene":
            continue
        rules = sorted(set(i["rule"] for i in items))
        out.append(f"[{step}] {fam.upper()} — {len(items)} finding(s): {', '.join(rules)[:120]}")
        for tip in _ROTATION.get(fam, _ROTATION["generic"]):
            out.append(f"     • {tip}")
        locs = sorted(set(f"{i['path']}" + (f"@{i['commit'][:8]}" if i.get("commit") else "")
                          for i in items))[:8]
        out.append("     ↳ " + "; ".join(locs))
        out.append("")
        step += 1
    hyg = fams.get("hygiene", [])
    if hyg:
        out.append(f"[{step}] REPOSITORY HYGIENE — {len(hyg)} item(s)")
        for h in hyg[:20]:
            out.append(f"     • {h['rule']}: {h['detail'][:110]}")
        out.append("     • git rm --cached <file> && echo '<file>' >> .gitignore  (keeps local copy)")
        out.append("")
    hist_paths = [f["path"] for f in findings
                  if f["source"] in ("history",) or f["rule_id"] == "hygiene-history-sensitive-file"]
    if hist_paths:
        out.append(history_purge_guide(hist_paths))
    else:
        out.append("History rewrite: not required for working-tree-only findings — remove the")
        out.append("literal, rotate, and commit. If the secret was ever pushed, see --purge-guide.")
    return "\n".join(out)


PRE_COMMIT_HOOK = """#!/bin/sh
# OGitSec pre-commit gate — generated by OGitSec {ver} ({site})
# Blocks commits whose staged changes introduce secrets of severity >= high.
if command -v OGitSec >/dev/null 2>&1; then
    OGitSec --path "$(git rev-parse --show-toplevel)" --staged --fail-on high --quiet
    rc=$?
    if [ $rc -ne 0 ]; then
        echo "OGitSec: potential secret in staged changes — commit blocked." >&2
        echo "Review with: OGitSec --staged ; bypass (not recommended): git commit --no-verify" >&2
        exit 1
    fi
fi
exit 0
"""
