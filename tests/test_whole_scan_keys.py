"""Whole-computer scan, found-key import, Keys view, status check, fingerprints, NVIDIA pattern.
Fake keys are built at runtime. HTTP is mocked."""
import io
import json
import random
import string
import sys
from pathlib import Path

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import env_import as ei  # noqa: E402
import key_monitor as km  # noqa: E402
import ks_extras as kx  # noqa: E402
import leak_scan as ls  # noqa: E402
import vault_core as vc  # noqa: E402

PW = "correct-horse-battery"


def rnd(n):
    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(n))


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("API_COLLECTOR_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("KEYSCOUT_FP_DIR", raising=False)
    for v in ("SAVVY_VAULT_PASSWORD", "KEYSCOUT_VAULT_PASSWORD"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(vc, "keychain_get", lambda: None)
    monkeypatch.setattr(vc, "keychain_set", lambda pw: True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: h))
    return h


def app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(ROOT / "keyvault_app.py"), default_timeout=60).run()


def page_text(at):
    parts = [str(e.value) for el in (at.main.markdown, at.main.code, at.main.caption, at.main.error,
                                    at.main.success, at.main.warning, at.main.info) for e in el]
    parts += [json.dumps(df.value.to_dict(), ensure_ascii=False) for df in at.main.dataframe]
    return " ".join(parts)


def unlocked(vault=None):
    vc.create_vault(PW)
    if vault:
        vc.save_vault(PW, vault)
    at = app()
    at.sidebar.text_input[0].input(PW)
    next(b for b in at.sidebar.button if b.label == "Unlock").click().run()
    assert at.session_state.unlocked
    return at


def submit(at, whole=False):
    if whole:
        at.checkbox(key="scan_whole").check()
    at.button(key="FormSubmitter:leak_scan_form-Scan").click().run()
    assert not at.exception
    return at


def plant(home):
    nv, gh = "nvapi-" + rnd(50), "ghp_" + rnd(36)
    proj = home / "code" / "p"
    proj.mkdir(parents=True)
    (proj / ".env").write_text(f"NVIDIA_API_KEY={nv}\n", encoding="utf-8")
    (proj / ".env.example").write_text("NVIDIA_API_KEY=your-key-here\n", encoding="utf-8")
    (proj / "cfg.py").write_text(f'T = "{gh}"\n', encoding="utf-8")
    return proj, nv, gh


def test_unchecked_blank_still_errors():
    at = submit(app())
    assert "Type the path of a project folder first." in page_text(at)


def test_checked_scans_home_and_finds_env_and_key(home):
    proj, nv, gh = plant(home)
    at = submit(app(), whole=True)
    text = page_text(at)
    assert "Found 2 possible keys on this computer" in text
    assert "****" + nv[-4:] in text and "****" + gh[-4:] in text
    assert nv not in text and gh not in text and nv[:10] not in text
    assert str(proj / ".env") in text and ".env.example" not in text
    assert "Unlock the vault in the sidebar to bring these keys" in text


def test_bring_selected_into_vault(home):
    proj, nv, gh = plant(home)
    before = (proj / ".env").read_bytes()
    at = submit(unlocked(), whole=True)
    assert nv not in page_text(at)
    next(b for b in at.main.button if b.label == "Bring 1 key into the vault").click().run()
    assert not at.exception
    v = vc.load_vault(PW)
    e = v["NVIDIA_API_KEY"]
    assert e["key"] == nv and e["category"] == kx.FOUND_CATEGORY and e["service"] == "NVIDIA"
    assert e.get("vendor") == "nvidia"
    assert (proj / ".env").read_bytes() == before
    assert any("found on this computer" in str(x.value) for x in at.success)


def test_skip_dirs_symlinks_and_vault_folder(home, tmp_path, monkeypatch):
    good = home / "proj"
    good.mkdir()
    (good / "a.py").write_text('K = "ghp_' + rnd(36) + '"\n', encoding="utf-8")
    for d in ("node_modules/x", "Library/Caches/y", ".Trash/z", "AppData/Local/Temp/w", ".cache/q", "KSData"):
        p = home / d
        p.mkdir(parents=True)
        (p / "b.py").write_text('K = "ghp_' + rnd(36) + '"\n', encoding="utf-8")
    monkeypatch.setenv("API_COLLECTOR_DIR", str(home / "KSData"))
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "c.py").write_text('K = "ghp_' + rnd(36) + '"\n', encoding="utf-8")
    try:
        (home / "link").symlink_to(outside, target_is_directory=True)
    except OSError:
        pass
    res = kx.scan_whole(home)
    assert [h["where"] for h in res["hits"]] == ["proj/a.py:1"]
    capped = kx.scan_whole(home, max_files=0)
    assert capped["capped"] and capped["scanned"] == 0


def test_env_file_names():
    assert kx.is_env_file(".env") and kx.is_env_file(".env.local") and kx.is_env_file("prod.env")
    assert not kx.is_env_file(".env.example") and not kx.is_env_file(".env.sample")
    assert not kx.is_env_file(".env.template") and not kx.is_env_file(".envrc")


def test_nvapi_pattern():
    nv = "nvapi-" + rnd(50)
    assert [p for p, _ in ls.scan_line(f'x = "{nv}"')] == ["NVIDIA"]
    assert ei.guess_service("WHATEVER", nv) == "NVIDIA"
    assert km.vendor_from_key(nv) == "nvidia" and "nvidia" in km.CHECKS


def test_mask_mid():
    assert kx.mask_mid("a" * 12) == "****"
    k = "abcd" + "x" * 20 + "wxyz"
    assert kx.mask_mid(k) == "abcd\u2026wxyz"


class R:
    def __init__(self, code):
        self.status_code = code


def test_status_check_mocked(monkeypatch, capsys):
    calls = []

    def fake_get(url, headers=None, timeout=None):
        calls.append(url)
        assert timeout and timeout <= 10
        if "groq" in url:
            raise requests.ConnectionError("down")
        return R(401 if "github" in url else 200)

    monkeypatch.setattr(km.requests, "get", fake_get)
    keys = {"OPENAI_API_KEY": "sk-proj-" + rnd(40), "GITHUB_TOKEN": "ghp_" + rnd(36), "GROQ_API_KEY": "gsk_" + rnd(48),
            "STRIPE_KEY": "sk_live_" + rnd(30), "STRIPE_TEST": "sk_test_" + rnd(30), "XAI_API_KEY": "xai-" + rnd(50),
            "NVIDIA_API_KEY": "nvapi-" + rnd(50), "MYSTERY_TOKEN": rnd(30)}
    v = {n: vc.make_entry(k, ei.guess_service(n, k), "x") for n, k in keys.items()}
    c = kx.check_vault_status(v)
    st = {n: e["status"] for n, e in v.items()}
    assert st == {"OPENAI_API_KEY": "active", "GITHUB_TOKEN": "invalid/revoked", "GROQ_API_KEY": "unknown",
                  "STRIPE_KEY": "not checked, live Stripe key", "STRIPE_TEST": "active", "XAI_API_KEY": "active",
                  "NVIDIA_API_KEY": "active", "MYSTERY_TOKEN": "not checkable"}
    assert all(e["checked_at"] for e in v.values())
    assert c == {"total": 8, "active": 4, "invalid": 1, "unknown": 3}
    assert not any("stripe" in u for u in calls if "balance" in u) or len([u for u in calls if "stripe" in u]) == 1
    assert any("api.x.ai" in u for u in calls) and any("integrate.api.nvidia.com" in u for u in calls)
    out = capsys.readouterr()
    assert not any(k in out.out + out.err for k in keys.values())


def test_fingerprints_and_cli(tmp_path, monkeypatch, capsys):
    k1, k2 = "sk-proj-" + rnd(40), "ghp_" + rnd(36)
    p = kx.write_fingerprints({"a": vc.make_entry(k1, "OpenAI", "x"), "b": vc.make_entry(k2, "GitHub", "x")})
    assert p == tmp_path / "data" / ".keyscout" / "key_fingerprints.json"
    raw = p.read_text(encoding="utf-8")
    data = json.loads(raw)
    assert data["count"] == 2 and data["updated_at"] and kx.fingerprint(k1) in data["fingerprints"]
    assert k1 not in raw and k2 not in raw
    assert kx.is_mine(k1) and not kx.is_mine("sk-proj-" + rnd(40))
    monkeypatch.setattr(sys, "stdin", io.StringIO(k2 + "\n"))
    assert kx.main(["is-mine"]) == 0
    monkeypatch.setattr(sys, "stdin", io.StringIO("nope-" + rnd(30) + "\n"))
    assert kx.main(["is-mine"]) == 1
    out = capsys.readouterr().out
    assert k2 not in out


def test_keys_view_counter_status_and_mcp(tmp_path, monkeypatch):
    a = "sk-proj-" + rnd(40)
    at = unlocked({"OPENAI_API_KEY": vc.make_entry(a, "OpenAI", "Imported from .env")})
    text = page_text(at)
    assert a[:4] + "\u2026" + a[-4:] in text and a not in text and a[:10] not in text
    assert "Imported from .env" in text and "not checked" in text
    labels = [m.label for m in at.main.metric]
    assert {"Keys collected", "Active", "Invalid", "Unknown"} <= set(labels)
    assert "Custom MCP (build your own)" in [b.proto.label for b in at.main.get("link_button")]
    assert (tmp_path / "data" / ".keyscout" / "key_fingerprints.json").exists()
    monkeypatch.setattr(km.requests, "get", lambda url, headers=None, timeout=None: R(200))
    next(b for b in at.main.button if b.label == "Check if still active").click().run()
    assert not at.exception
    assert vc.load_vault(PW)["OPENAI_API_KEY"]["status"] == "active"
    assert "active" in page_text(at)
