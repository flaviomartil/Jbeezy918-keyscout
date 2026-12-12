#!/usr/bin/env python3
"""Resolve a vault name to an API key without the key ever appearing in source.

In Python:
    from resolve_key import resolve
    key = resolve("anthropic-main")

CLI (never prints the raw key):
    resolve_key.py --list                         names + masked previews
    resolve_key.py anthropic-main                 check it resolves (masked)
    resolve_key.py anthropic-main --env ANTHROPIC_API_KEY -- python3 my_script.py
                                                  run a command with the key in its env

Master password comes from KEYSCOUT_VAULT_PASSWORD or the password saved for the daily
check (macOS Keychain / Windows Credential Manager; tick it once when unlocking the app).
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vault_core import VaultError, load_vault, mask, master_password  # noqa: E402


def resolve(name: str, password: str | None = None) -> str:
    vault = load_vault(master_password(password))
    entry = vault.get(name)
    if entry is None:
        raise KeyError(f"No key named '{name}' in vault. Names: {', '.join(sorted(vault)) or 'none'}")
    return entry["key"] if isinstance(entry, dict) else entry


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    cmd: list[str] = []
    if "--" in argv:
        i = argv.index("--")
        argv, cmd = argv[:i], argv[i + 1 :]

    p = argparse.ArgumentParser(description="Resolve a vault name (raw key is never printed).")
    p.add_argument("name", nargs="?")
    p.add_argument("--list", action="store_true", help="list names with masked previews")
    p.add_argument("--env", metavar="VAR", help="env var to set for the command after --")
    a = p.parse_args(argv)

    try:
        if a.list:
            vault = load_vault(master_password())
            if not vault:
                print("Vault is empty.")
            for n, e in sorted(vault.items()):
                key = e["key"] if isinstance(e, dict) else e
                svc = e.get("service", "") if isinstance(e, dict) else ""
                print(f"{n:30} {svc:28} {mask(key)}")
            return 0
        if not a.name:
            p.print_help()
            return 1
        key = resolve(a.name)
        if cmd:
            if not a.env:
                print("Error: --env VAR is required when running a command.", file=sys.stderr)
                return 1
            env = {**os.environ, a.env: key}
            if sys.platform == "win32":
                # Windows has no real exec: os.execvpe returns early and mangles exit codes.
                return subprocess.run(cmd, env=env).returncode
            os.execvpe(cmd[0], cmd, env)
        print(f"OK {a.name} -> {mask(key)}")
        return 0
    except (VaultError, KeyError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
