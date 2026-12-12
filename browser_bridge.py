#!/usr/bin/env python3
"""Local bridge that lets the KeyScout browser extension save a key into the vault.

The browser extension lives in `extension/`. It watches provider pages for a key you
just created and, when you click Save, posts it here:

    POST http://127.0.0.1:8532/save
    X-KeyScout-Token: <the token from extension_token>
    {"key": "...", "service": "Example", "name": "example-main"}

Only this computer can reach the listener: it binds to 127.0.0.1, never to a LAN or
public address. Requests from web pages (an Origin header that is not the extension)
are refused, so a visited site cannot quietly write to the vault. The key is never
printed or logged, and the response only contains a masked preview.

Run it in a terminal (the app keeps working normally):

    python3 browser_bridge.py                # start the listener
    python3 browser_bridge.py --show-token   # print the token to paste in the extension
    python3 browser_bridge.py --reset-token  # make a new token (paste it again)
    python3 browser_bridge.py --port 8532    # use a different local port

The master password comes from the same place as the other command-line tools:
KEYSCOUT_VAULT_PASSWORD or the password saved for the daily check. Nothing leaves
this computer.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import env_import as ei  # noqa: E402
import key_monitor as km  # noqa: E402
import vault_core as vc  # noqa: E402

try:
    import license_core as lc  # noqa: E402
except Exception:  # licensing is optional for this tool
    lc = None

HOST = "127.0.0.1"
PORT = int(os.environ.get("KEYSCOUT_BRIDGE_PORT", "8532"))
TOKEN_HEADER = "X-KeyScout-Token"
TOKEN_FILE = "extension_token"
MAX_BODY = 16_384
MIN_KEY = 8
MAX_KEY = 4_000
CATEGORY = "Saved from browser"
SAVE_PATHS = ("/", "/save", "/save-key", "/key", "/keys", "/add", "/store",
              "/api/save", "/api/key", "/api/keys", "/api/v1/save", "/api/v1/keys",
              "/v1/save", "/v1/key", "/v1/keys", "/keys/save")


class BridgeError(Exception):
    """A request the bridge refuses, with the HTTP status that explains why."""

    def __init__(self, message: str, status: int = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.status = int(status)


def token_path() -> Path:
    return vc.data_dir() / TOKEN_FILE


def _write_token(token: str) -> None:
    path = token_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp_token_")
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def pairing_token(create: bool = True) -> str:
    """The shared secret the extension sends. Kept in a 0600 file beside the vault."""
    path = token_path()
    try:
        token = path.read_text(encoding="utf-8").strip()
    except OSError:
        token = ""
    if token:
        return token
    if not create:
        return ""
    token = secrets.token_urlsafe(32)
    _write_token(token)
    return token


def reset_token() -> str:
    token = secrets.token_urlsafe(32)
    _write_token(token)
    return token


def slug(name: str) -> str:
    """Same vault-name rules as the app: lowercase words joined by single dashes."""
    return re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-")[:30]


def key_problem(key: str) -> str | None:
    """Why this value is not accepted as an API key, or None."""
    if not key:
        return "A key is required."
    if len(key) < MIN_KEY:
        return "That value is too short to be an API key."
    if len(key) > MAX_KEY:
        return "That value is too long to be an API key."
    if any(c.isspace() or ord(c) < 32 for c in key):
        return "An API key cannot contain spaces or control characters."
    return None


def save_key(payload, service: str | None = None, name: str | None = None,
             password: str | None = None) -> dict:
    """Save one key from the extension. Returns a masked summary, never the key.

    `payload` is normally the decoded JSON object. A bare string also works, which keeps
    the function easy to call from tests and small scripts.
    """
    if isinstance(payload, str):
        payload = {"key": payload, "service": service, "name": name}
    if not isinstance(payload, dict):
        raise BridgeError("Send a JSON object with a key field.")
    raw = payload.get("key")
    if not isinstance(raw, str):
        raise BridgeError("A key is required.")
    key = raw.strip()
    problem = key_problem(key)
    if problem:
        raise BridgeError(problem)

    service = str(payload.get("service") or "").strip()[:80]
    name_hint = str(payload.get("name") or "").strip()
    if not service:
        service = ei.guess_service(name_hint, key) or "Unknown service"
    category = str(payload.get("category") or CATEGORY).strip()[:80] or CATEGORY

    try:
        pw = password or vc.master_password()
        vault = vc.load_vault(pw)
    except vc.VaultError as e:
        raise BridgeError(f"Can't open the vault: {e}", HTTPStatus.CONFLICT) from None

    for existing_name, entry in vault.items():
        if isinstance(entry, dict) and entry.get("key") == key:
            return {"ok": True, "duplicate": True, "name": existing_name,
                    "service": entry.get("service") or service,
                    "masked": vc.mask(key)}

    if lc is not None:
        try:
            allowed = lc.can_add_key(len(vault))
        except Exception:
            allowed = True
        if not allowed:
            raise BridgeError("The vault is full for this plan.", HTTPStatus.CONFLICT)

    base = slug(name_hint) or slug(service) or "key"
    final, n = base, 2
    while final in vault:  # never silently replace an existing entry
        final, n = f"{base}-{n}"[:30].rstrip("-"), n + 1

    entry = vc.make_entry(key, service, category)
    vendor = km.vendor_from_service({"service": service})
    if vendor:
        entry["vendor"] = vendor

    try:
        fresh = vc.load_vault(pw)  # reload right before saving, like the app does
        if final in fresh:
            final, n = f"{base}-{n}", n + 1
            while final in fresh:
                final, n = f"{base}-{n}"[:30].rstrip("-"), n + 1
        fresh[final] = entry
        vc.save_vault(pw, fresh)
    except vc.VaultError as e:
        raise BridgeError(f"Can't save to the vault: {e}", HTTPStatus.CONFLICT) from None

    return {"ok": True, "duplicate": False, "name": final, "service": service,
            "masked": vc.mask(key)}


save_key_from_extension = save_key
handle_save = save_key
store_from_extension = save_key
receive_key = save_key


def _origin(headers) -> str:
    return (headers.get("Origin") or "").strip()


def origin_allowed(origin: str) -> bool:
    """Browser pages may not write to the vault; only our extension (or local tools)."""
    if not origin:
        return True
    if origin.startswith(("chrome-extension://", "moz-extension://", "safari-web-extension://")):
        return True
    try:
        parsed = urlparse(origin)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in {
        "127.0.0.1", "localhost", "::1",
    }


def token_ok(server_token: str | None, headers, query: str) -> bool:
    """No Origin means a local tool (curl, tests); browsers always send Origin."""
    origin = _origin(headers)
    if not origin:
        return True
    if not server_token:
        return True
    given = (headers.get(TOKEN_HEADER) or "").strip()
    if not given:
        values = parse_qs(query).get("token") or []
        given = values[0] if values else ""
    return bool(given) and hmac.compare_digest(given, server_token)


class BridgeHandler(BaseHTTPRequestHandler):
    server_version = "KeyScoutBridge/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # never log URLs or request bodies
        return

    def _cors(self) -> None:
        origin = _origin(self.headers)
        if origin_allowed(origin) and origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", f"Content-Type, {TOKEN_HEADER}")
            self.send_header("Access-Control-Max-Age", "600")

    def _send(self, status: int, body: dict) -> None:
        data = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._cors()
        self.end_headers()
        self.wfile.write(data)

    def _error(self, status: int, message: str) -> None:
        # Refused requests may still have an unread body; do not reuse the connection.
        self.close_connection = True
        self._send(status, {"ok": False, "error": message})

    def do_OPTIONS(self) -> None:  # noqa: N802 (http.server naming)
        origin = _origin(self.headers)
        if origin and not origin_allowed(origin):
            self._error(HTTPStatus.FORBIDDEN, "This page may not use the KeyScout bridge.")
            return
        self.send_response(HTTPStatus.NO_CONTENT)
        self._cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path in ("/health", "/ping", "/"):
            self._send(HTTPStatus.OK, {"ok": True, "app": "keyscout", "vault": vc.vault_exists()})
            return
        self._error(HTTPStatus.NOT_FOUND, "Unknown path.")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path not in SAVE_PATHS:
            self._error(HTTPStatus.NOT_FOUND, "Unknown path.")
            return
        if not origin_allowed(_origin(self.headers)):
            self._error(HTTPStatus.FORBIDDEN, "This page may not use the KeyScout bridge.")
            return
        if not token_ok(getattr(self.server, "bridge_token", None), self.headers, parsed.query):
            self._error(HTTPStatus.UNAUTHORIZED, "Missing or wrong KeyScout token.")
            return
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Send application/json.")
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._error(HTTPStatus.BAD_REQUEST, "Bad Content-Length.")
            return
        if length <= 0:
            self._error(HTTPStatus.BAD_REQUEST, "Empty request body.")
            return
        if length > MAX_BODY:
            self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body is too large.")
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._error(HTTPStatus.BAD_REQUEST, "Body must be valid JSON.")
            return
        try:
            result = save_key(payload, password=getattr(self.server, "bridge_password", None))
        except BridgeError as e:
            self._error(e.status, str(e))
            return
        except Exception:
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "The bridge could not save the key.")
            return
        self._send(HTTPStatus.OK, result)


def make_server(port: int = PORT, token: str | None = None,
                password: str | None = None) -> ThreadingHTTPServer:
    """A loopback-only HTTP server. The caller runs serve_forever (or its own thread)."""
    server = ThreadingHTTPServer((HOST, int(port)), BridgeHandler)
    server.daemon_threads = True
    server.bridge_token = token
    server.bridge_password = password
    return server


def serve(port: int = PORT, token: str | None = None, password: str | None = None) -> None:
    server = make_server(port, token, password)
    print(f"KeyScout bridge listening on http://{HOST}:{server.server_address[1]} (127.0.0.1 only).")
    print(f"Pairing token file: {token_path()}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(description="Local key receiver for the KeyScout browser extension.")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--show-token", action="store_true", help="print the token to paste into the extension")
    ap.add_argument("--reset-token", action="store_true", help="replace the token, then print the new one")
    a = ap.parse_args(argv)

    if a.reset_token:
        print(reset_token())
        return 0
    if a.show_token:
        print(pairing_token())
        return 0
    try:
        serve(a.port, token=pairing_token())
    except OSError as e:
        print(f"Can't listen on {HOST}:{a.port}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
