#!/usr/bin/env python3
"""One-click launcher for KeyScout.

Double-click the packaged KeyScout.app / KeyScout.exe, or run this file with Python.
It starts the local Streamlit server, waits until it is listening, and opens the
browser at 127.0.0.1. Nothing is exposed to the network and no keys leave the computer.

This is also the PyInstaller entry point; see keyscout.spec and build.py.
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path

APP_NAME = "KeyScout"
APP_SCRIPT = "keyvault_app.py"
HOST = "127.0.0.1"
DEFAULT_PORT = 8531
BROWSER_TIMEOUT = 20.0


def bundle_dir() -> Path:
    """Folder holding the bundled files.

    PyInstaller one-file builds unpack into a temporary folder named by sys._MEIPASS.
    Running from source, that is simply the folder containing this file.
    """
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


def app_script() -> Path:
    return bundle_dir() / APP_SCRIPT


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def user_data_dir() -> Path:
    """Persistent per-user data folder for a packaged app.

    A one-file build is unpacked fresh on every run, so the vault must live somewhere
    stable (Application Support on macOS, AppData on Windows, XDG data on Linux).
    """
    override = os.environ.get("API_COLLECTOR_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
        return base / APP_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME
    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / APP_NAME


def configure_data_dir() -> Path | None:
    """Point the vault at a persistent folder when running as a packaged app.

    A source checkout keeps the vault beside the code, as the README describes. An
    explicit API_COLLECTOR_DIR always wins (used by tests and command-line tools).
    """
    if not is_frozen() or os.environ.get("API_COLLECTOR_DIR"):
        return None
    data = user_data_dir()
    data.mkdir(parents=True, exist_ok=True)
    os.environ["API_COLLECTOR_DIR"] = str(data)
    return data


def find_free_port(preferred: int = DEFAULT_PORT) -> int:
    """Use the usual port when it is free, otherwise let the OS pick an open one."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((HOST, preferred))
            return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        return int(sock.getsockname()[1])


def server_url(port: int) -> str:
    return f"http://{HOST}:{port}"


def streamlit_command(port: int, script: Path | None = None) -> list[str]:
    """argv that starts the local Streamlit server in headless mode.

    The browser is opened by open_browser_when_ready instead, so a slow machine does
    not show a connection error before the server is ready.
    """
    return [
        "streamlit",
        "run",
        str(script or app_script()),
        "--server.address",
        HOST,
        "--server.port",
        str(port),
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
        "--global.developmentMode",
        "false",
    ]


def wait_for_server(port: int, timeout: float = BROWSER_TIMEOUT) -> bool:
    """True once the local port accepts connections."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def open_browser_when_ready(port: int, timeout: float = BROWSER_TIMEOUT) -> bool:
    """Open the default browser after the server is up. Returns True if it opened."""
    if not wait_for_server(port, timeout):
        return False
    webbrowser.open(server_url(port))
    return True


def _ensure_stdio() -> None:
    """Windowed Windows builds have no console, so sys.stdout/stderr can be None."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=APP_NAME, description="Start KeyScout in your browser.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="preferred local port")
    parser.add_argument("--no-browser", action="store_true", help="start the server without opening a browser")
    args = parser.parse_args(argv)

    script = app_script()
    if not script.is_file():
        print(f"{APP_NAME}: cannot find {script}", file=sys.stderr)
        return 1

    _ensure_stdio()
    configure_data_dir()
    os.chdir(bundle_dir())

    port = find_free_port(args.port)
    if not args.no_browser:
        threading.Thread(target=open_browser_when_ready, args=(port,), daemon=True).start()

    from streamlit.web import cli as streamlit_cli

    sys.argv = streamlit_command(port, script)
    try:
        return int(streamlit_cli.main() or 0)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
