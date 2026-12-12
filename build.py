#!/usr/bin/env python3
"""Build the one-click KeyScout desktop app for the current operating system.

    python3 build.py

Output:
    macOS   dist/KeyScout.app
    Windows dist/KeyScout.exe
    Linux   dist/KeyScout

PyInstaller builds only for the OS it runs on. Run this script on a Mac to get the
Mac app and on Windows to get the .exe (the GitHub workflow does both).
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def artifact_path() -> Path:
    if sys.platform == "darwin":
        return ROOT / "dist" / "KeyScout.app"
    if sys.platform == "win32":
        return ROOT / "dist" / "KeyScout.exe"
    return ROOT / "dist" / "KeyScout"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the KeyScout desktop app.")
    parser.add_argument("--no-install", action="store_true", help="skip installing build requirements")
    args = parser.parse_args(argv)

    if not args.no_install:
        subprocess.check_call([
            sys.executable, "-m", "pip", "install",
            "-r", str(ROOT / "requirements.txt"),
            "-r", str(ROOT / "requirements-build.txt"),
        ])

    subprocess.check_call([
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", str(ROOT / "keyscout.spec"),
    ], cwd=ROOT)

    print(f"Built {artifact_path()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
