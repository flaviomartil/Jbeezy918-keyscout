"""Open-source build: no license server, no limits, nothing to buy."""
from __future__ import annotations

PRICING_URL = ""
PORTAL_URL = ""
FOUNDER_PLAN = "lifetime"
UNLIMITED = 10**9


class LicenseError(Exception):
    code = "disabled"


def state(now=None, data=None) -> dict:
    return {"plan": "open", "name": "Open source", "limits": {"keys": UNLIMITED, "searches": UNLIMITED},
            "mode": "open", "banner": None, "status_line": "Open source, no limits"}


def check(now=None, force=False) -> str:
    return "skipped"


def can_add_key(vault_size: int, now=None) -> bool:
    return True


def activate(key: str, app_version: str = "1.0", now=None) -> dict:
    raise LicenseError("This is the free open-source build. There is nothing to activate.")


def deactivate() -> None:
    return None
