#!/usr/bin/env python3
"""KeyScout leak scanner: finds API keys left in files or git history. Local only, no network.

  python leak_scan.py [PATH]          scan a folder (default: current folder)
  python leak_scan.py --git-history   also scan every commit (git log -p)
  python leak_scan.py --staged        scan only files staged for commit (used by the hook)
  python leak_scan.py --install-hook  add a git pre-commit hook that runs --staged
Exit code 1 if anything is found. Secrets are always masked (last 4 characters only).
Allowlist: a .keyscoutignore file (glob patterns, one per line) or `keyscout:allow` on the line.
"""
from __future__ import annotations

import argparse
import fnmatch
import math
import re
import subprocess
import sys
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", "dist", "build"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".pkg",
              ".dmg", ".exe", ".dll", ".so", ".dylib", ".pyc", ".woff", ".woff2", ".ttf", ".mp3", ".mp4",
              ".mov", ".sqlite", ".db", ".enc", ".salt", ".bin", ".jar", ".class", ".icns"}
ALLOW = "keyscout:allow"

# Order matters: more specific prefixes first, so sk-ant- is never reported as OpenAI.
PATTERNS = [
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI", re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}")),
    ("OpenAI (legacy)", re.compile(r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b|\bsk-[A-Za-z0-9]{48}\b")),
    ("GitHub", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("Stripe", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}\b")),
    ("Slack", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("xAI", re.compile(r"\bxai-[A-Za-z0-9]{40,}\b")),
    ("Groq", re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b")),
    ("NVIDIA", re.compile(r"\bnvapi-[A-Za-z0-9_-]{40,}")),
    ("Hugging Face", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("Resend", re.compile(r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b")),
    ("SendGrid", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b")),
    ("Twilio", re.compile(r"\bSK[0-9a-fA-F]{32}\b|\bAC[0-9a-fA-F]{32}\b")),
    ("Mailgun", re.compile(r"\bkey-[A-Za-z0-9]{32}\b")),
    ("Brevo (Sendinblue)", re.compile(r"\bxkeysib-[A-Za-z0-9]{20,}\b")),
    ("Notion", re.compile(r"\bsecret_[A-Za-z0-9]{43}\b")),
    ("DigitalOcean", re.compile(r"\bdop_v1_[A-Za-z0-9_-]{64}\b")),
    ("Square", re.compile(r"\bsq0[A-Za-z0-9_-]{20,}\b")),
    ("Linear", re.compile(r"\blin_api_[A-Za-z0-9]{20,}\b")),
]
GENERIC = re.compile(
    r"""(?i)\b([A-Z0-9_.-]*(?:_KEY|_SECRET|_TOKEN|APIKEY|_PASSWORD))\b["']?\s*[:=]\s*["']?([A-Za-z0-9_\-+/=.]{20,})""")
PLACEHOLDER = re.compile(r"(?i)(x{6,}|your|example|changeme|placeholder|dummy|<|\$\{|process\.env|os\.environ)")


def mask(secret: str) -> str:
    """Last 4 characters only, same as the vault (the provider name says what kind of key it is)."""
    if len(secret) <= 12:
        return "****"
    return f"****{secret[-4:]}"


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def scan_line(line: str) -> list[tuple[str, str]]:
    """(provider, secret) pairs found on one line. Lines with keyscout:allow are skipped."""
    if ALLOW in line:
        return []
    found, spans = [], []
    for name, rx in PATTERNS:
        for m in rx.finditer(line):
            if any(a <= m.start() < b for a, b in spans):
                continue
            spans.append(m.span())
            found.append((name, m.group(0)))
    for m in GENERIC.finditer(line):
        val = m.group(2)
        if any(a <= m.start(2) < b for a, b in spans) or PLACEHOLDER.search(val):
            continue
        if entropy(val) >= 3.5 and re.search(r"\d", val) and re.search(r"[A-Za-z]", val):
            found.append((f"Generic secret ({m.group(1)})", val))
    return found


def load_ignore(root: Path) -> list[str]:
    f = root / ".keyscoutignore"
    if not f.is_file():
        return []
    lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
    return [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]


def ignored(rel: str, patterns: list[str]) -> bool:
    rel = rel.replace("\\", "/")
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(Path(rel).name, p) or rel.startswith(p.rstrip("/") + "/")
               for p in patterns)


def is_binary(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXT:
        return True
    try:
        with path.open("rb") as fh:
            return b"\0" in fh.read(4096)
    except OSError:
        return True


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]) or p.name in SKIP_DIRS:
            continue
        if p.is_file() and not p.is_symlink():
            yield p


def scan_text(text: str, label: str) -> list[dict]:
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        for provider, secret in scan_line(line):
            hits.append({"where": f"{label}:{no}", "provider": provider, "masked": mask(secret)})
    return hits


def scan_file(path: Path, label: str) -> list[dict]:
    try:
        if path.stat().st_size > MAX_BYTES or is_binary(path):
            return []
        return scan_text(path.read_text(encoding="utf-8", errors="ignore"), label)
    except OSError:
        return []


class TooManyFiles(Exception):
    """Raised by scan_path when max_files is reached; .hits holds what was found so far."""

    def __init__(self, hits: list[dict], scanned: int):
        super().__init__(f"stopped after {scanned} files")
        self.hits, self.scanned = hits, scanned


def scan_path(root: Path, max_files: int | None = None) -> list[dict]:
    root = root.resolve()
    base = root if root.is_dir() else root.parent
    patterns = load_ignore(base)
    hits, scanned = [], 0
    for f in iter_files(root):
        rel = f.relative_to(base).as_posix()
        if rel == ".keyscoutignore" or ignored(rel, patterns):
            continue
        if max_files is not None and scanned >= max_files:
            raise TooManyFiles(hits, scanned)
        scanned += 1
        hits += scan_file(f, rel)
    return hits


def _git(root: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"git failed: {r.stderr.decode('utf-8', 'ignore').strip()}")
    return r.stdout.decode("utf-8", "ignore")


def scan_git_history(root: Path) -> list[dict]:
    """Added lines in every commit. Reported as commit:file:line-in-diff."""
    patterns, hits = load_ignore(root), []
    commit, fname, n = "?", "?", 0
    for line in _git(root, "log", "-p", "--all", "--no-color", "--unified=0").splitlines():
        if line.startswith("commit "):
            commit = line.split()[1][:8]
        elif line.startswith("+++ "):
            fname = line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            n = int(m.group(1)) - 1 if m else 0
        elif line.startswith("+") and not line.startswith("+++"):
            n += 1
            if ignored(fname, patterns):
                continue
            for provider, secret in scan_line(line[1:]):
                hits.append({"where": f"{commit}:{fname}:{n}", "provider": provider, "masked": mask(secret)})
    return hits


def scan_staged(root: Path) -> list[dict]:
    patterns, hits = load_ignore(root), []
    names = _git(root, "diff", "--cached", "--name-only", "--diff-filter=ACM", "-z").split("\0")
    for name in filter(None, names):
        if ignored(name, patterns) or Path(name).suffix.lower() in BINARY_EXT:
            continue
        blob = subprocess.run(["git", "-C", str(root), "show", f":{name}"], capture_output=True).stdout
        if len(blob) > MAX_BYTES or b"\0" in blob[:4096]:
            continue
        hits += scan_text(blob.decode("utf-8", "ignore"), name)
    return hits


HOOK = """#!/bin/sh
# KeyScout pre-commit hook: blocks commits that contain API keys. Bypass once: git commit --no-verify
SCAN="{scan}"
for PY in "{venv_posix}" "{venv_win}" python3 python py; do
  if command -v "$PY" >/dev/null 2>&1 || [ -x "$PY" ]; then
    exec "$PY" "$SCAN" --staged .
  fi
done
echo "KeyScout: no Python found, skipping key scan." >&2
exit 0
"""


def install_hook(repo: Path) -> Path:
    """Git for Windows runs hooks with its own sh, so one sh hook works on Mac, Linux and Windows."""
    hooks = Path(_git(repo, "rev-parse", "--git-path", "hooks").strip())
    hooks = hooks if hooks.is_absolute() else repo / hooks
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "pre-commit"
    if hook.exists():
        backup = hook.with_name("pre-commit.keyscout-backup")
        if not backup.exists():
            hook.replace(backup)
            print(f"Existing hook kept as {backup.name}")
    app = Path(__file__).resolve().parent
    text = HOOK.format(scan=Path(__file__).resolve().as_posix(),
                       venv_posix=(app / ".venv/bin/python").as_posix(),
                       venv_win=(app / ".venv/Scripts/python.exe").as_posix())
    with open(hook, "w", encoding="utf-8", newline="\n") as fh:  # Path.write_text(newline=) needs 3.10+
        fh.write(text)
    try:
        hook.chmod(0o755)
    except OSError:
        pass
    return hook


def report(hits: list[dict]) -> None:
    if not hits:
        print("KeyScout: no keys found.")
        return
    print(f"KeyScout found {len(hits)} possible key(s):")
    for h in hits:
        print(f"  {h['where']}  {h['provider']}  {h['masked']}")
    print("Rotate any real key that was committed or shared. To allow a line, add 'keyscout:allow'.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Find leaked API keys (local only).")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--git-history", action="store_true", help="also scan all git commits")
    ap.add_argument("--staged", action="store_true", help="scan only staged files (pre-commit)")
    ap.add_argument("--install-hook", action="store_true", help="install a git pre-commit hook")
    a = ap.parse_args(argv)
    root = Path(a.path)
    if a.install_hook:
        print(f"Installed {install_hook(root)}")
        return 0
    if a.staged:
        hits = scan_staged(root)
    else:
        hits = scan_path(root)
        if a.git_history:
            hits += scan_git_history(root.resolve())
    report(hits)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
