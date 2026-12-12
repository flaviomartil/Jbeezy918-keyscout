"""Tests run against a temp vault dir and never touch the real Keychain or clipboard."""
import json, os, subprocess, sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import vault_core as vc  # noqa: E402
import catalog_scraper as cs  # noqa: E402
import clipboard_washer as cw  # noqa: E402

PW = "correct-horse-battery"
FAKE = "sk-ant-api03-" + "x" * 40


@pytest.fixture(autouse=True)
def tmpvault(tmp_path, monkeypatch):
    monkeypatch.setenv("API_COLLECTOR_DIR", str(tmp_path))
    monkeypatch.delenv("SAVVY_VAULT_PASSWORD", raising=False)
    monkeypatch.setattr(vc, "keychain_get", lambda: None)
    monkeypatch.setattr(vc, "keychain_set", lambda pw: True)
    return tmp_path


def test_roundtrip_and_permissions(tmpvault):
    vc.create_vault(PW)
    vc.save_vault(PW, {"a": vc.make_entry(FAKE, "Anthropic", "llm")})
    assert vc.load_vault(PW)["a"]["key"] == FAKE
    assert vc.load_vault(PW)["a"]["added"]  # timestamp now filled in
    assert oct(vc.vault_path().stat().st_mode)[-3:] == "600"
    assert FAKE.encode() not in vc.vault_path().read_bytes()


def test_new_vault_never_overwrites_existing(tmpvault):
    vc.create_vault(PW)
    vc.save_vault(PW, {"keep": vc.make_entry(FAKE, "x", None)})
    with pytest.raises(vc.VaultError):
        vc.create_vault("another-password")
    assert "keep" in vc.load_vault(PW)


def test_wrong_password_and_missing_salt(tmpvault):
    vc.create_vault(PW)
    with pytest.raises(vc.VaultError, match="Wrong"):
        vc.load_vault("nope-nope-nope")
    vc.salt_path().unlink()
    with pytest.raises(vc.VaultError, match="salt"):
        vc.load_vault(PW)
    assert not vc.salt_path().exists()  # old code silently made a new salt here


def test_resolver_never_prints_raw_key(tmpvault, monkeypatch):
    vc.create_vault(PW)
    vc.save_vault(PW, {"main": vc.make_entry(FAKE, "Anthropic", "llm")})
    env = {**os.environ, "API_COLLECTOR_DIR": str(tmpvault), "SAVVY_VAULT_PASSWORD": PW}
    r = subprocess.run([sys.executable, str(ROOT / "resolve_key.py"), "main"], capture_output=True, text=True, env=env)
    assert r.returncode == 0 and FAKE not in r.stdout and "••••xxxx" in r.stdout and "sk-a" not in r.stdout
    r = subprocess.run([sys.executable, str(ROOT / "resolve_key.py"), "--list"], capture_output=True, text=True, env=env)
    assert "main" in r.stdout and FAKE not in r.stdout
    r = subprocess.run([sys.executable, str(ROOT / "resolve_key.py"), "main", "--env", "K", "--",
                        sys.executable, "-c", "import os;print(len(os.environ['K']))"], capture_output=True, text=True, env=env)
    assert r.stdout.strip() == str(len(FAKE))
    monkeypatch.setenv("SAVVY_VAULT_PASSWORD", PW)
    import resolve_key
    assert resolve_key.resolve("main") == FAKE
    with pytest.raises(KeyError):
        resolve_key.resolve("missing")


def test_scraper_parses_both_table_styles():
    md = """### Animals
API | Description | Auth | HTTPS | CORS
|:---|:---|:---|:---|:---|
| [Cats](https://docs.thecatapi.com/) | Pictures of cats | `apiKey` | Yes | No |
| [Dogs](https://dog.ceo/dog-api/) | Stanford Dogs | No | Yes | Yes |
### Open Data
|      [Weather Pro](https://wx.example.com)     | Forecasts  |   apiKey   |  Yes  |  Yes  |
"""
    rows = cs.parse_readme(md, "t")
    assert [r["name"] for r in rows] == ["Cats", "Dogs", "Weather Pro"]
    assert rows[0]["pricing"] == "unknown" and rows[1]["pricing"] == "free"
    assert rows[2]["category"] == "open-data" and rows[0]["auth"] == "apiKey"
    cat, added = cs.merge([{"name": "Dogs", "key_url": "x"}], rows)
    assert added == 2 and cat[0]["source"] == "curated"


@pytest.mark.parametrize("text,kind", [
    (FAKE, "anthropic"), ("AIza" + "A" * 35, "google"), ("ghp_" + "a" * 36, "github"),
    ("gsk_" + "a" * 50, "groq"), ("generate_top_3_uncontested", None),
    ("self.generate_top_3_uncontested", None), ("hello world", None),
    (f"api_key = '{FAKE}'", None), ("def f():\n  return 1", None),
])
def test_washer_only_hits_real_key_formats(text, kind):
    assert cw.classify(text) == kind


def test_app_create_save_replace_and_reopen(tmpvault):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "keyvault_app.py"), default_timeout=60).run()
    assert not at.exception
    at.sidebar.text_input[0].input(PW); at.sidebar.text_input[1].input(PW)
    at.sidebar.checkbox[0].uncheck()
    at.sidebar.button[0].click().run()
    assert at.session_state.unlocked and vc.vault_exists()
    # save a key through the first Discover form
    form_inputs = [t for t in at.main.text_input if t.label == "Paste the API key"]
    form_inputs[0].input(FAKE)
    at.button(key="FormSubmitter:add_0-Save to vault").click().run()
    assert not at.exception
    vault = vc.load_vault(PW)
    assert len(vault) == 1 and next(iter(vault.values()))["key"] == FAKE
    # same name again without Replace -> refused
    [t for t in at.main.text_input if t.label == "Paste the API key"][0].input("sk-ant-api03-" + "y" * 40)
    at.button(key="FormSubmitter:add_0-Save to vault").click().run()
    assert next(iter(vc.load_vault(PW).values()))["key"] == FAKE
    # raw key never rendered anywhere in the page
    assert FAKE not in json.dumps([str(e.value) for el in (at.main.markdown, at.main.code, at.main.caption) for e in el])
    # fresh session: unlock with password
    at2 = AppTest.from_file(str(ROOT / "keyvault_app.py"), default_timeout=60).run()
    at2.sidebar.text_input[0].input(PW); at2.sidebar.checkbox[0].uncheck()
    at2.sidebar.button[0].click().run()
    assert at2.session_state.unlocked and len(at2.session_state.vault) == 1


def test_top_picks_three_per_tier():
    sys.modules.pop("keyvault_app", None)
    import importlib.util, types
    src = (ROOT / "keyvault_app.py").read_text(encoding="utf-8")
    ns = {}
    exec("from __future__ import annotations\nimport re\n" + src[src.index("# what people type"):src.index("def slug(")], ns)
    cat = [{"name": f"Voice{i}", "description": "voice api", "pricing": p, "category": "voice"}
           for i, p in enumerate(["free"] * 5 + ["free-tier"] * 4 + ["paid"] * 2)]
    picks = ns["top_picks"](ns["filter_catalog"](cat, "voice", "all", "all"))
    assert [len(picks[t]) for t in ("free", "free-tier", "paid")] == [3, 3, 2]
    junk = [{"name": "DocStruct", "description": "invoice parsing", "pricing": "free"}]
    assert ns["filter_catalog"](junk, "voice", "all", "all") == []
