#!/usr/bin/env python3
"""KeyScout catalog updates: new APIs arrive by themselves, no reinstall.

The app (and the daily key check) download the latest API list from a public, read-only
address. Nothing about the user or their keys is sent; it's a plain download, like an app
checking for updates. Free plans get a new list once a month, Plus and Founder Pass daily.

Every list is signed. The app accepts it only if the signature matches the public key
shipped in catalog_pubkey.txt and the file's SHA-256 matches the signed manifest, so a
hijacked download address can't slip fake "key page" links into anyone's app.

  python3 catalog_update.py           check now (respects the plan's schedule)
  python3 catalog_update.py --force   check now regardless of schedule
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_core as vc  # noqa: E402

FEED_URL = "https://keyscout-catalog.pages.dev"
APP_DIR = Path(__file__).resolve().parent
PUBKEY_FILE = APP_DIR / "catalog_pubkey.txt"
SHIPPED = APP_DIR / "catalog.json"
DAY = 86400
FREE_EVERY, PAID_EVERY = 30 * DAY, 1 * DAY
NOTIFY_EVERY = 28 * DAY          # at most one "new APIs" popup a month
MAX_BYTES = 25 * 1024 * 1024
MIN_ITEMS = 1000                 # a list this small is a broken export, not an update
TIMEOUT = 15


def feed_url() -> str:
    return os.environ.get("KEYSCOUT_CATALOG_URL", FEED_URL).rstrip("/")


def feed_path() -> Path:
    return vc.data_dir() / "catalog_feed.json"


def state_path() -> Path:
    return vc.data_dir() / "catalog_state.json"


def load_state() -> dict:
    try:
        return json.loads(state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".cat_")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def save_state(state: dict) -> None:
    _atomic_write(state_path(), json.dumps(state, indent=1).encode("utf-8"))


def catalog_path() -> Path:
    """The list the app should show: the downloaded one if we have a valid one, else the
    list that shipped with the installer."""
    p = feed_path()
    return p if p.is_file() and p.stat().st_size > 0 else SHIPPED


def public_key() -> bytes | None:
    raw = os.environ.get("KEYSCOUT_CATALOG_PUBKEY")
    if not raw:
        try:
            raw = PUBKEY_FILE.read_text(encoding="utf-8").strip()
        except OSError:
            return None
    try:
        key = base64.b64decode(raw)
        return key if len(key) == 32 else None
    except ValueError:
        return None


def verify_manifest(body: bytes, sig_b64: str) -> dict | None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    key = public_key()
    if key is None:
        return None
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(base64.b64decode(sig_b64.strip()), body)
        manifest = json.loads(body)
    except (InvalidSignature, ValueError, TypeError):
        return None
    if manifest.get("v") != 1 or not isinstance(manifest.get("sha256"), str):
        return None
    return manifest


def clean_items(items) -> list[dict] | None:
    """Keep only well-formed rows whose links are https. None if the list itself is bad."""
    if not isinstance(items, list) or len(items) < MIN_ITEMS:
        return None
    out = []
    for i in items:
        if not isinstance(i, dict) or not isinstance(i.get("name"), str) or not i["name"].strip():
            continue
        if not str(i.get("key_url", "")).startswith("https://"):
            continue
        row = {k: v for k, v in i.items() if not (k.endswith("_url") and v and not str(v).startswith("https://"))}
        out.append(row)
    import link_fixes
    out = link_fixes.apply(out, link_fixes.load_dead())  # dead key links -> sign-up page; dead docs dropped
    return out if len(out) >= MIN_ITEMS else None


def plan_is_paid() -> bool:
    """Open-source build: everyone gets the daily list."""
    return True


def due(state: dict, paid: bool, now: float) -> bool:
    return now - state.get("last_check", 0) >= (PAID_EVERY if paid else FREE_EVERY)


def _get(url: str) -> bytes:
    import requests
    r = requests.get(url, timeout=TIMEOUT, stream=True, headers={"User-Agent": "KeyScout catalog update"})
    r.raise_for_status()
    data = b""
    for chunk in r.iter_content(65536):
        data += chunk
        if len(data) > MAX_BYTES:
            raise ValueError("catalog too large")
    return data


def _names(path: Path) -> set[str]:
    try:
        return {i["name"].lower() for i in json.loads(path.read_text(encoding="utf-8")) if isinstance(i, dict) and "name" in i}
    except (OSError, ValueError, TypeError, KeyError):
        return set()


def update(force: bool = False, now: float | None = None, paid: bool | None = None) -> dict:
    """Check for a newer signed list and install it. Never raises; never blocks the vault.
    Returns {"status": skipped|current|updated|error, ...}."""
    now = time.time() if now is None else now
    state = load_state()
    paid = plan_is_paid() if paid is None else paid
    if not force and not due(state, paid, now):
        return {"status": "skipped"}
    result: dict = {"status": "error"}
    try:
        base = feed_url()
        body = _get(base + "/manifest.json")
        sig = _get(base + "/manifest.sig").decode("ascii", "ignore")
        manifest = verify_manifest(body, sig)
        if manifest is None:
            result = {"status": "error", "detail": "signature check failed; kept the current list"}
        elif manifest.get("version", "") <= state.get("version", "") and feed_path().exists():
            result = {"status": "current", "version": manifest.get("version")}
        else:
            raw = _get(base + "/" + manifest.get("file", "catalog.json"))
            if hashlib.sha256(raw).hexdigest() != manifest["sha256"]:
                result = {"status": "error", "detail": "download didn't match the signed list; kept the current list"}
            else:
                items = clean_items(json.loads(raw))
                if items is None:
                    result = {"status": "error", "detail": "list looked broken; kept the current list"}
                else:
                    before = _names(catalog_path())
                    _atomic_write(feed_path(), json.dumps(items, ensure_ascii=False).encode("utf-8"))
                    new = [i for i in items if i["name"].lower() not in before] if before else []
                    state["unannounced"] = state.get("unannounced", 0) + len(new)
                    state["unannounced_free"] = state.get("unannounced_free", 0) + sum(
                        i.get("pricing") in ("free", "free-tier") for i in new)
                    state.update(version=manifest.get("version", ""), count=len(items),
                                 updated=datetime.fromtimestamp(now).isoformat(timespec="seconds"))
                    result = {"status": "updated", "version": state["version"], "count": len(items), "new": len(new)}
    except Exception as e:  # offline, DNS, HTTP error, bad JSON: try again next time
        result = {"status": "error", "detail": type(e).__name__}
    state["last_check"] = now
    state["last_result"] = result.get("status")
    save_state(state)
    return result


def announcement(now: float | None = None) -> str | None:
    """Text for the once-a-month "new APIs" popup, or None. Marks it as shown."""
    now = time.time() if now is None else now
    state = load_state()
    n = state.get("unannounced", 0)
    if n <= 0 or now - state.get("last_notified", 0) < NOTIFY_EVERY:
        return None
    free = state.get("unannounced_free", 0)
    state.update(unannounced=0, unannounced_free=0, last_notified=now)
    save_state(state)
    extra = f", {free} with a free option" if free else ""
    return f"{n} new APIs added{extra}. Open KeyScout to search them."


def main(argv: list[str] | None = None) -> int:
    force = "--force" in (argv if argv is not None else sys.argv[1:])
    r = update(force=force)
    print(json.dumps(r))
    return 0 if r["status"] != "error" else 1


if __name__ == "__main__":
    sys.exit(main())
