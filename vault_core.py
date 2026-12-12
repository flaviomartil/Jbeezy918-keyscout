#!/usr/bin/env python3
"""Shared encrypted-vault logic for the KeyScout app, resolver and key monitor.

Vault = Fernet(PBKDF2-SHA256(master password, salt)) over a JSON dict.
vault.enc starts with a one-line header naming the KDF and its iteration count, so the
cost can rise later without breaking old vaults. A vault with no header is the original
format (480,000 iterations); unlocking it in the app re-wraps it at the current count.
Files live next to this module unless API_COLLECTOR_DIR is set (used by tests).
"""

from __future__ import annotations

import base64
import functools
import json
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KEYCHAIN_SERVICE = "keyscout"
LEGACY_KEYCHAIN_SERVICE = "savvy-api-collector"  # read-only fallback for vaults made before the rename
KEYCHAIN_ACCOUNT = "vault-master"
PASSWORD_ENV = "KEYSCOUT_VAULT_PASSWORD"
LEGACY_PASSWORD_ENV = "SAVVY_VAULT_PASSWORD"
ITERATIONS = 600_000         # OWASP 2023+ guidance for PBKDF2-HMAC-SHA256
LEGACY_ITERATIONS = 480_000  # vaults written before the header existed
MIN_PASSWORD = 8
_HEADER = b"KSV2 "


def credential_store() -> str:
    """What the OS calls the place a saved password lives, for on-screen text."""
    if sys.platform == "darwin":
        return "macOS Keychain"
    if sys.platform == "win32":
        return "Windows Credential Manager"
    return "system keyring (macOS Keychain / Windows Credential Manager)"


def data_dir() -> Path:
    return Path(os.environ.get("API_COLLECTOR_DIR", Path(__file__).parent))


def vault_path() -> Path:
    return data_dir() / "vault.enc"


def salt_path() -> Path:
    return data_dir() / "vault.salt"


class VaultError(Exception):
    """Wrong password, missing salt, or a corrupted vault."""


def vault_exists() -> bool:
    return vault_path().exists()


def _atomic_write(path: Path, data: bytes) -> None:
    """Write via temp file + rename so a crash never leaves a half-written vault."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp_")
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _read_salt() -> bytes:
    if not salt_path().exists():
        raise VaultError(
            "vault.salt is missing, so vault.enc can never be decrypted. "
            "Restore vault.salt from your backup."
        )
    return salt_path().read_bytes()


@functools.lru_cache(maxsize=4)
def _derive(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def _fernet(password: str, salt: bytes, iterations: int = ITERATIONS) -> Fernet:
    """PBKDF2 is slow on purpose; the last few derivations are cached in memory so a save
    right after an unlock doesn't pay for it twice."""
    return Fernet(_derive(password, salt, iterations))


def _pack(token: bytes, iterations: int = ITERATIONS) -> bytes:
    head = json.dumps({"kdf": "pbkdf2-sha256", "iter": iterations}, separators=(",", ":")).encode()
    return _HEADER + head + b"\n" + token


def _unpack(blob: bytes) -> tuple[int, bytes]:
    """(iterations, Fernet token). No header = the original 480k format."""
    if not blob.startswith(_HEADER):
        return LEGACY_ITERATIONS, blob
    head, _, token = blob[len(_HEADER):].partition(b"\n")
    try:
        meta = json.loads(head)
        if meta.get("kdf") != "pbkdf2-sha256":
            raise ValueError(meta.get("kdf"))
        return int(meta["iter"]), token
    except (ValueError, KeyError, TypeError):
        raise VaultError("This vault was written by a newer KeyScout. Update the app to open it.") from None


def vault_kdf() -> dict:
    """KDF details of the vault on disk (for the app and tests). Never reads the contents."""
    iterations, _ = _unpack(vault_path().read_bytes())
    return {"kdf": "pbkdf2-sha256", "iter": iterations}


def password_problem(password: str) -> str | None:
    """Why a new master password is refused, or None."""
    if len(password) < MIN_PASSWORD:
        return f"Master password must be at least {MIN_PASSWORD} characters."
    return None


def password_hint(password: str) -> str:
    """Plain-language strength hint shown while creating a vault. Advice only, never blocks."""
    if not password:
        return ""
    kinds = sum(bool(any(f(c) for c in password)) for f in (str.islower, str.isupper, str.isdigit))
    kinds += any(not c.isalnum() for c in password)
    if len(password) < MIN_PASSWORD:
        return f"Too short: use at least {MIN_PASSWORD} characters."
    if len(set(password)) <= 3 or password.lower() in {"password", "password1", "12345678", "qwertyui"}:
        return "Weak: easy to guess. Try a short sentence you'll remember."
    if len(password) >= 16 or (len(password) >= 12 and kinds >= 3):
        return "Strong."
    if len(password) >= 12 or kinds >= 3:
        return "OK. Longer is stronger: 16+ characters or a short sentence is best."
    return "Weak: add length. A short sentence of 4+ words is easy to remember and hard to guess."


def create_vault(password: str) -> None:
    """Create a brand-new empty vault. Refuses to overwrite an existing one."""
    problem = password_problem(password)
    if problem:
        raise VaultError(problem)
    if vault_exists():
        raise VaultError("A vault already exists here. Unlock it instead of creating a new one.")
    salt = os.urandom(16)
    _atomic_write(salt_path(), salt)
    _atomic_write(vault_path(), _pack(_fernet(password, salt).encrypt(b"{}")))


def load_vault(password: str, upgrade: bool = False) -> dict:
    """Decrypt the vault. upgrade=True (the app's unlock) re-wraps an older, weaker-KDF vault
    at the current iteration count; the contents are unchanged."""
    if not vault_exists():
        raise VaultError("No vault yet. Create one first.")
    iterations, token = _unpack(vault_path().read_bytes())
    salt = _read_salt()
    try:
        raw = _fernet(password, salt, iterations).decrypt(token)
    except InvalidToken:
        raise VaultError("Wrong master password (or the vault file is corrupted).") from None
    vault = json.loads(raw.decode())
    if upgrade and iterations < ITERATIONS:
        save_vault(password, vault)
    return vault


def save_vault(password: str, vault: dict) -> None:
    data = json.dumps(vault, indent=2).encode()
    _atomic_write(vault_path(), _pack(_fernet(password, _read_salt()).encrypt(data)))


def make_entry(key: str, service: str, category: str | None) -> dict:
    return {
        "key": key,
        "service": service,
        "category": category,
        "added": datetime.now().isoformat(timespec="seconds"),
    }


def mask(value: str) -> str:
    """Safe preview: the last 4 characters only. Short values show nothing."""
    if len(value) <= 10:
        return "••••"
    return f"••••{value[-4:]}"


# ---------- OS credential store for the master password (optional, CLI tools only) ----------
# The app never unlocks from here: anyone who can reach 127.0.0.1 on this computer could
# click a one-click unlock. Only resolve_key.py and key_monitor.py read it.
def keychain_get() -> str | None:
    try:
        import keyring

        for service in (KEYCHAIN_SERVICE, LEGACY_KEYCHAIN_SERVICE):
            pw = keyring.get_password(service, KEYCHAIN_ACCOUNT)
            if pw:
                return pw
    except Exception:
        pass
    return None


def keychain_set(password: str) -> bool:
    """Uses the Security framework via keyring, so the password never hits argv."""
    try:
        import keyring

        keyring.set_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, password)
        return True
    except Exception:
        return False


def keychain_clear() -> None:
    try:
        import keyring
    except Exception:
        return
    for service in (KEYCHAIN_SERVICE, LEGACY_KEYCHAIN_SERVICE):
        try:
            keyring.delete_password(service, KEYCHAIN_ACCOUNT)
        except Exception:
            pass


def master_password(explicit: str | None = None) -> str:
    """explicit arg > KEYSCOUT_VAULT_PASSWORD (or the older SAVVY_VAULT_PASSWORD) > saved password."""
    pw = explicit or os.environ.get(PASSWORD_ENV) or os.environ.get(LEGACY_PASSWORD_ENV) or keychain_get()
    if not pw:
        raise VaultError(
            f"No master password available. In the app, tick 'Save for the daily check and command line "
            f"({credential_store()})' when you unlock, or set {PASSWORD_ENV}."
        )
    return pw
