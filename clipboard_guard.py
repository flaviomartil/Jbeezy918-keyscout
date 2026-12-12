"""Clear a just-saved API key off the clipboard after 45 seconds.

Only acts on the exact value that was saved, and only if it is still on the clipboard
when the timer fires, so it never wipes something you copied since. The key is passed
through stdin/stdout of the OS clipboard tools, never on a command line, and never logged.
Works on macOS (pbpaste/pbcopy) and Windows (PowerShell). Elsewhere it does nothing.
"""

from __future__ import annotations

import subprocess
import sys
import threading

CLEAR_AFTER = 45
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_PS = ["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command"]


def supported() -> bool:
    return sys.platform in ("darwin", "win32")


def read() -> str | None:
    try:
        if sys.platform == "darwin":
            r = subprocess.run(["pbpaste"], capture_output=True, timeout=5)
        elif sys.platform == "win32":
            r = subprocess.run(_PS + ["[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw"],
                               capture_output=True, timeout=10, creationflags=_NO_WINDOW)
        else:
            return None
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def clear() -> bool:
    try:
        if sys.platform == "darwin":
            r = subprocess.run(["pbcopy"], input=b"", timeout=5)
        elif sys.platform == "win32":
            r = subprocess.run(_PS + ["Add-Type -AssemblyName System.Windows.Forms; "
                                      "[System.Windows.Forms.Clipboard]::Clear()"],
                               capture_output=True, timeout=10, creationflags=_NO_WINDOW)
        else:
            return False
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def clear_if_unchanged(value: str) -> bool:
    """Clear only if the clipboard still holds exactly this value. True if it cleared."""
    current = read()
    if current is None or current.strip() != value.strip() or not value.strip():
        return False
    return clear()


def schedule_clear(value: str, seconds: float = CLEAR_AFTER) -> threading.Timer | None:
    """Start the countdown in the background. Returns the timer (tests cancel it) or None."""
    if not supported() or not value.strip():
        return None
    t = threading.Timer(seconds, clear_if_unchanged, args=(value,))
    t.daemon = True
    t.start()
    return t
