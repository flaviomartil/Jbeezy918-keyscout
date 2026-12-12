"""Browser bridge: save a key from the extension to the local vault, loopback only.

Fake keys are built at runtime. The HTTP tests use a real server on an ephemeral port.
"""
import http.client
import json
import random
import stat
import string
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import browser_bridge as bb  # noqa: E402
import vault_core as vc  # noqa: E402

rng = random.Random(4)
PW = "test-" + "pw" * 6
TOKEN = "pairing-token-for-tests"


def rnd(n):
    return "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(n))


@pytest.fixture
def vault(tmp_path, monkeypatch):
    monkeypatch.setenv("API_COLLECTOR_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("KEYSCOUT_VAULT_PASSWORD", raising=False)
    monkeypatch.delenv("SAVVY_VAULT_PASSWORD", raising=False)
    monkeypatch.setattr(vc, "master_password", lambda explicit=None: PW)
    monkeypatch.setattr(vc, "keychain_get", lambda: None)
    vc.create_vault(PW)
    return tmp_path


@pytest.fixture
def server(vault):
    srv = bb.make_server(0, token=TOKEN, password=PW)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(2)


def post(srv, payload, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
    try:
        conn.request("POST", "/save", body=json.dumps(payload),
                     headers={"Content-Type": "application/json", **(headers or {})})
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


def test_saves_masked_and_builds_name(vault):
    key = "sk-proj-" + rnd(40)
    result = bb.save_key({"key": key, "service": "OpenAI"})
    assert result == {"ok": True, "duplicate": False, "name": "openai", "service": "OpenAI",
                      "masked": "••••" + key[-4:]}
    assert key not in json.dumps(result)
    entry = vc.load_vault(PW)["openai"]
    assert entry["key"] == key and entry["service"] == "OpenAI"
    assert entry["category"] == bb.CATEGORY and entry["vendor"] == "openai"


def test_duplicate_is_not_added_twice(vault):
    key = "ghp_" + rnd(36)
    first = bb.save_key({"key": key, "name": "github-main", "service": "GitHub"})
    second = bb.save_key({"key": key, "name": "other-name", "service": "GitHub"})
    assert first["name"] == "github-main" and not first["duplicate"]
    assert second["duplicate"] and second["name"] == "github-main"
    assert sorted(vc.load_vault(PW)) == ["github-main"]


def test_existing_name_gets_a_number_instead_of_overwrite(vault):
    a, b = "sk-ant-" + rnd(40), "sk-ant-" + rnd(40)
    bb.save_key({"key": a, "name": "claude", "service": "Anthropic"})
    result = bb.save_key({"key": b, "name": "claude", "service": "Anthropic"})
    vault = vc.load_vault(PW)
    assert result["name"] == "claude-2"
    assert vault["claude"]["key"] == a and vault["claude-2"]["key"] == b


def test_bare_string_and_service_guess(vault):
    key = "gsk_" + rnd(48)
    result = bb.save_key(key)
    assert result["name"] == "groq" and result["service"] == "Groq"


@pytest.mark.parametrize("payload,message", [
    ({}, "A key is required."),
    ({"key": "short"}, "too short"),
    ({"key": "has spaces in it"}, "spaces"),
    ({"key": 123456789}, "A key is required."),
])
def test_bad_input_is_refused(vault, payload, message):
    with pytest.raises(bb.BridgeError) as err:
        bb.save_key(payload)
    assert message in str(err.value)


def test_token_file_is_private_and_stable(vault):
    token = bb.pairing_token()
    assert len(token) >= 32 and bb.pairing_token() == token
    assert stat.S_IMODE(bb.token_path().stat().st_mode) == 0o600
    new = bb.reset_token()
    assert new != token and bb.pairing_token() == new


def test_http_save_from_extension_origin(server):
    key = "AIza" + rnd(35)
    status, body = post(server, {"key": key, "service": "Google"},
                        {"Origin": "chrome-extension://abcdefgh", "X-KeyScout-Token": TOKEN})
    assert status == 200 and body["ok"] and body["name"] == "google"
    assert key not in json.dumps(body)
    assert vc.load_vault(PW)["google"]["key"] == key


def test_http_refuses_wrong_token_from_extension(server):
    status, body = post(server, {"key": "sk-proj-" + rnd(40)},
                        {"Origin": "chrome-extension://abcdefgh", "X-KeyScout-Token": "wrong"})
    assert status == 401 and not body["ok"]
    assert vc.load_vault(PW) == {}


def test_http_refuses_an_ordinary_web_page(server):
    status, body = post(server, {"key": "sk-proj-" + rnd(40)},
                        {"Origin": "https://evil.example", "X-KeyScout-Token": TOKEN})
    assert status == 403 and not body["ok"]
    assert vc.load_vault(PW) == {}


def test_http_rejects_bad_content_type_and_huge_body(server):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    try:
        conn.request("POST", "/save", body="key=x", headers={"Content-Type": "text/plain"})
        assert conn.getresponse().status == 415
    finally:
        conn.close()
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    try:
        conn.request("POST", "/save", body="x" * (bb.MAX_BODY + 1),
                     headers={"Content-Type": "application/json"})
        assert conn.getresponse().status == 413
    finally:
        conn.close()


def test_health_does_not_need_a_token(server):
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    try:
        conn.request("GET", "/health")
        response = conn.getresponse()
        body = json.loads(response.read())
        assert response.status == 200 and body["app"] == "keyscout" and body["vault"] is True
    finally:
        conn.close()


def test_server_binds_only_to_loopback(server):
    assert server.server_address[0] == "127.0.0.1"


def test_extension_files_are_local_only():
    ext = ROOT / "extension"
    manifest = json.loads((ext / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["host_permissions"]
    assert all(url.startswith("http://127.0.0.1") for url in manifest["host_permissions"])
    for name in ("background.js", "content.js", "popup.html", "popup.js", "options.html", "options.js"):
        assert (ext / name).is_file()
    for script in ("background.js", "content.js", "popup.js", "options.js"):
        text = (ext / script).read_text(encoding="utf-8")
        for marker in ("https://", "http://"):
            if marker in text:
                assert "http://127.0.0.1" in text
    background = (ext / "background.js").read_text(encoding="utf-8")
    assert "127.0.0.1" in background and "fetch(" in background
