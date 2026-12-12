#!/usr/bin/env python3
"""Clipboard washer: if an API key sits on the clipboard for 45s, clear it.

Deliberately strict. It only reacts to well-known vendor key formats, never to
"random-looking" text, because a loose detector once masked plain code
identifiers (savvykey watcher, Sep 2026). It only clears, never rewrites, and
only if the SAME key is still there when the timer fires. The key is never printed.

  python3 clipboard_washer.py              run in the foreground (Ctrl+C to stop)
  python3 clipboard_washer.py --seconds 30
  python3 clipboard_washer.py --test "text" print whether text would be washed
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vault_core import mask  # noqa: E402

PATTERNS = {
    "anthropic": r"sk-ant-[A-Za-z0-9_\-]{20,}",
    "openai": r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}",
    "openrouter": r"sk-or-v1-[a-f0-9]{40,}",
    "groq": r"gsk_[A-Za-z0-9]{40,}",
    "google": r"AIza[0-9A-Za-z_\-]{35}",
    "github": r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}",
    "slack": r"xox[abposr]-[A-Za-z0-9\-]{10,}",
    "stripe": r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}",
    "aws": r"(?:AKIA|ASIA)[A-Z0-9]{16}",
    "huggingface": r"hf_[A-Za-z0-9]{30,}",
    "nvidia": r"nvapi-[A-Za-z0-9_\-]{40,}",
    "replicate": r"r8_[A-Za-z0-9]{30,}",
    "telegram": r"\d{8,10}:[A-Za-z0-9_\-]{35}",
    "elevenlabs": r"sk_[a-f0-9]{48}",
    "jwt": r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
}
KEY_RE = re.compile(r"^\s*(?:" + "|".join(f"(?P<{k}>{v})" for k, v in PATTERNS.items()) + r")\s*$")


def classify(text: str) -> str | None:
    """Vendor name if the WHOLE clipboard is one key, else None (code that merely contains a key is left alone)."""
    if not text or len(text) > 600 or "\n" in text.strip():
        return None
    m = KEY_RE.match(text)
    return m.lastgroup if m else None


def paste() -> str:
    return subprocess.run(["pbpaste"], capture_output=True, text=True).stdout


def clear() -> None:
    subprocess.run(["pbcopy"], input="", text=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Clear API keys off the clipboard after a delay.")
    ap.add_argument("--seconds", type=int, default=45)
    ap.add_argument("--test", metavar="TEXT")
    a = ap.parse_args()

    if a.test is not None:
        kind = classify(a.test)
        print(f"would wash ({kind})" if kind else "left alone")
        return 0

    print(f"Clipboard washer on. Keys are cleared after {a.seconds}s. Ctrl+C to stop.", flush=True)
    seen, deadline, kind = None, 0.0, None
    try:
        while True:
            cur = paste()
            if cur != seen:
                seen = cur
                kind = classify(cur)
                deadline = time.time() + a.seconds if kind else 0.0
                if kind:
                    print(f"{time.strftime('%H:%M:%S')} {kind} key copied ({mask(cur.strip())}), clearing in {a.seconds}s", flush=True)
            elif kind and time.time() >= deadline:
                clear()
                print(f"{time.strftime('%H:%M:%S')} cleared {kind} key from clipboard", flush=True)
                seen, kind = "", None
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nWasher stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
