"""Catalog updates: signed, checksummed, schedule by plan, never breaks the app."""
import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import catalog_update as cu  # noqa: E402

DAY = 86400
NOW = 1_800_000_000


def items(n, prefix="api"):
    return [{"name": f"{prefix}{i}", "key_url": f"https://{prefix}{i}.example/keys", "pricing": "free" if i % 2 else "paid",
             "category": "x"} for i in range(n)]


class Feed:
    """A fake download address: serves manifest, signature and list from memory."""

    def __init__(self, key, catalog, version="2026-10-20", tamper=None):
        self.raw = json.dumps(catalog).encode()
        m = {"v": 1, "version": version, "file": "catalog.json", "sha256": hashlib.sha256(self.raw).hexdigest(),
             "count": len(catalog)}
        self.manifest = json.dumps(m).encode()
        self.sig = base64.b64encode(key.sign(self.manifest))
        if tamper == "list":
            self.raw = self.raw.replace(b"https://api1.", b"https://evil1.")
        if tamper == "manifest":
            self.manifest = self.manifest.replace(b'"count"', b'"Count"')
        self.calls = []

    def get(self, url):
        self.calls.append(url)
        return {"manifest.json": self.manifest, "manifest.sig": self.sig, "catalog.json": self.raw}[url.rsplit("/", 1)[1]]


@pytest.fixture()
def env(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    monkeypatch.setenv("API_COLLECTOR_DIR", str(tmp_path))
    monkeypatch.setenv("KEYSCOUT_CATALOG_PUBKEY", base64.b64encode(pub).decode())
    shipped = tmp_path / "shipped.json"
    shipped.write_text(json.dumps(items(1500)), encoding="utf-8")
    monkeypatch.setattr(cu, "SHIPPED", shipped)
    return key


def use(monkeypatch, feed):
    monkeypatch.setattr(cu, "_get", feed.get)
    return feed


def test_first_run_downloads_and_counts_new(env, monkeypatch):
    use(monkeypatch, Feed(env, items(1500) + items(40, "new")))
    r = cu.update(now=NOW, paid=False)
    assert r == {"status": "updated", "version": "2026-10-20", "count": 1540, "new": 40}
    assert cu.catalog_path() == cu.feed_path() and len(json.loads(cu.feed_path().read_text())) == 1540



@pytest.mark.parametrize("tamper", ["list", "manifest"])
def test_tampered_downloads_are_refused(env, monkeypatch, tamper):
    use(monkeypatch, Feed(env, items(1500), tamper=tamper))
    r = cu.update(now=NOW, force=True)
    assert r["status"] == "error" and not cu.feed_path().exists()
    assert cu.catalog_path() == cu.SHIPPED


def test_wrong_signing_key_refused(env, monkeypatch):
    use(monkeypatch, Feed(Ed25519PrivateKey.generate(), items(1500)))
    assert cu.update(now=NOW, force=True)["status"] == "error" and not cu.feed_path().exists()


def test_no_public_key_means_no_updates(env, monkeypatch):
    monkeypatch.delenv("KEYSCOUT_CATALOG_PUBKEY")
    monkeypatch.setattr(cu, "PUBKEY_FILE", Path("/nonexistent/key.txt"))
    use(monkeypatch, Feed(env, items(1500)))
    assert cu.update(now=NOW, force=True)["status"] == "error" and not cu.feed_path().exists()


def test_broken_or_tiny_list_refused_and_non_https_dropped(env, monkeypatch):
    use(monkeypatch, Feed(env, items(10)))
    assert cu.update(now=NOW, force=True)["status"] == "error"
    bad = items(1500) + [{"name": "phish", "key_url": "http://phish.example"},
                         {"name": "ok", "key_url": "https://ok.example", "docs_url": "javascript:alert(1)"}]
    use(monkeypatch, Feed(env, bad, version="2026-10-21"))
    assert cu.update(now=NOW + DAY, force=True)["status"] == "updated"
    rows = {i["name"]: i for i in json.loads(cu.feed_path().read_text())}
    assert "phish" not in rows and "docs_url" not in rows["ok"]


def test_offline_keeps_current_list(env, monkeypatch):
    def down(url):
        raise OSError("offline")
    monkeypatch.setattr(cu, "_get", down)
    assert cu.update(now=NOW, force=True)["status"] == "error"
    assert cu.catalog_path() == cu.SHIPPED and cu.load_state()["last_check"] == NOW


def test_monthly_announcement(env, monkeypatch):
    use(monkeypatch, Feed(env, items(1500) + items(12, "new")))
    cu.update(now=NOW, paid=True)
    msg = cu.announcement(now=NOW)
    assert msg.startswith("12 new APIs added, 6 with a free option")
    assert cu.announcement(now=NOW + DAY) is None            # shown, nothing new since
    use(monkeypatch, Feed(env, items(1500) + items(15, "new"), version="2026-10-22"))
    cu.update(now=NOW + 2 * DAY, paid=True)
    assert cu.announcement(now=NOW + 3 * DAY) is None        # less than a month since the last popup
    assert cu.announcement(now=NOW + 29 * DAY).startswith("3 new APIs")


def test_dead_links_are_fixed():
    import link_fixes
    dead = {"https://a.io/key", "https://a.io/docs", "https://b.io/key", "https://c.io/key"}
    r = link_fixes.fix_row({"name": "A", "key_url": "https://a.io/key", "signup_url": "https://a.io/signup",
                            "docs_url": "https://a.io/docs"}, dead)
    assert r["key_url"] == "https://a.io/signup" and r["link_type"] == "sign-up" and "docs_url" not in r
    r = link_fixes.fix_row({"name": "B", "key_url": "https://b.io/key"}, dead)
    assert r["key_url"] == "https://b.io/" and r["link_type"] == "homepage"
    assert link_fixes.fix_row({"name": "C", "key_url": "https://c.io/key"}, dead | {"https://c.io/"}) is None
    assert link_fixes.fix_row({"name": "D", "key_url": "https://d.io/k"}, dead)["key_url"] == "https://d.io/k"
