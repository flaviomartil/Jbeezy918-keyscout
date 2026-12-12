"""Code-review and FIX_FIRST fixes: KDF upgrade, masking, no one-click unlock, idle lock,
forms that keep a pasted key, reload-before-save, bad dates, customer-only wording."""
import base64
import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import vault_core as vc  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC  # noqa: E402

PW = "correct-horse-battery"
KEY = "sk-ant-api03-" + "k" * 40


@pytest.fixture(autouse=True)
def tmpvault(tmp_path, monkeypatch):
    monkeypatch.setenv("API_COLLECTOR_DIR", str(tmp_path))
    for v in ("SAVVY_VAULT_PASSWORD", "KEYSCOUT_VAULT_PASSWORD"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(vc, "keychain_get", lambda: None)
    monkeypatch.setattr(vc, "keychain_set", lambda pw: True)
    return tmp_path


def write_legacy_vault(data: dict) -> None:
    """Exactly what the 480k, header-less version wrote."""
    salt = b"s" * 16
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480_000)
    f = Fernet(base64.urlsafe_b64encode(kdf.derive(PW.encode())))
    vc.salt_path().write_bytes(salt)
    vc.vault_path().write_bytes(f.encrypt(json.dumps(data).encode()))


# ---------- KDF ----------
def test_new_vault_records_600k():
    vc.create_vault(PW)
    assert vc.vault_kdf() == {"kdf": "pbkdf2-sha256", "iter": 600_000}
    assert vc.vault_path().read_bytes().startswith(b"KSV2 ")


def test_old_vault_still_opens_and_is_rewrapped_on_app_unlock():
    write_legacy_vault({"a": {"key": KEY, "service": "Anthropic Claude"}})
    assert vc.vault_kdf()["iter"] == 480_000
    assert vc.load_vault(PW)["a"]["key"] == KEY       # CLI read: no change on disk
    assert vc.vault_kdf()["iter"] == 480_000
    assert vc.load_vault(PW, upgrade=True)["a"]["key"] == KEY
    assert vc.vault_kdf()["iter"] == 600_000            # app unlock re-wrapped it
    assert vc.load_vault(PW)["a"]["key"] == KEY


def test_wrong_password_on_old_vault_does_not_rewrap():
    write_legacy_vault({})
    before = vc.vault_path().read_bytes()
    with pytest.raises(vc.VaultError):
        vc.load_vault("wrong-password!", upgrade=True)
    assert vc.vault_path().read_bytes() == before


def test_unknown_future_kdf_is_a_clear_error():
    vc.create_vault(PW)
    vc.vault_path().write_bytes(b'KSV2 {"kdf":"argon9","iter":1}\nxxx')
    with pytest.raises(vc.VaultError, match="newer KeyScout"):
        vc.load_vault(PW)


# ---------- small items ----------
def test_mask_shows_last_four_only():
    assert vc.mask(KEY) == "••••kkkk" and "sk-a" not in vc.mask(KEY) and "len" not in vc.mask(KEY)
    assert vc.mask("short") == "••••"


def test_password_hint():
    assert vc.password_hint("abc").startswith("Too short")
    assert vc.password_hint("password").startswith("Weak")
    assert vc.password_hint("correct horse battery staple") == "Strong."
    with pytest.raises(vc.VaultError):
        vc.create_vault("short")


def test_old_password_env_and_keychain_name_still_work(monkeypatch):
    monkeypatch.setenv("SAVVY_VAULT_PASSWORD", "old-env")
    assert vc.master_password() == "old-env"
    monkeypatch.setenv("KEYSCOUT_VAULT_PASSWORD", "new-env")
    assert vc.master_password() == "new-env"


def test_keychain_falls_back_to_the_pre_rename_entry(monkeypatch):
    import importlib
    real = importlib.reload(vc)  # undo the fixture's stub for this test only
    store = {(real.LEGACY_KEYCHAIN_SERVICE, real.KEYCHAIN_ACCOUNT): "legacy-pw"}
    fake = type("K", (), {"get_password": staticmethod(lambda s, a: store.get((s, a)))})
    monkeypatch.setitem(sys.modules, "keyring", fake)
    assert real.keychain_get() == "legacy-pw"


def test_platform_wording(monkeypatch):
    monkeypatch.setattr(vc.sys, "platform", "win32")
    assert vc.credential_store() == "Windows Credential Manager"
    monkeypatch.setattr(vc.sys, "platform", "darwin")
    assert vc.credential_store() == "macOS Keychain"


# ---------- app ----------
def app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(ROOT / "keyvault_app.py"), default_timeout=60).run()


def unlock(at, pw=PW):
    at.sidebar.text_input[0].input(pw)
    next(b for b in at.sidebar.button if b.label == "Unlock").click().run()
    return at


def test_no_one_click_keychain_unlock_even_with_saved_password(monkeypatch):
    vc.create_vault(PW)
    monkeypatch.setattr(vc, "keychain_get", lambda: PW)  # a saved password exists
    at = app()
    labels = [b.label for b in at.sidebar.button]
    assert [l for l in labels if "nlock" in l] == ["Unlock"] and not at.session_state.unlocked
    assert not any("Keychain" in l or "Credential" in l for l in labels)
    assert at.sidebar.checkbox[0].value is False      # "save it" box starts unticked
    assert "Keychain" in at.sidebar.checkbox[0].label or "Credential" in at.sidebar.checkbox[0].label


def test_create_vault_box_unticked_by_default():
    at = app()
    assert at.sidebar.checkbox[0].value is False


def test_idle_auto_lock(monkeypatch):
    vc.create_vault(PW)
    at = unlock(app())
    assert at.session_state.unlocked
    at.session_state.last_active = time.time() - 16 * 60
    at.run()
    assert not at.session_state.unlocked and at.session_state.password == ""
    assert any("idle minutes" in str(i.value) for i in at.main.info)


def test_duplicate_name_warning_keeps_pasted_key_and_save_confirms():
    vc.create_vault(PW)
    vc.save_vault(PW, {"thing": vc.make_entry(KEY, "X", "x")})
    at = unlock(app())
    at.main.expander  # noqa: B018
    tabs_vault = at.tabs[1]
    tabs_vault.text_input(key="custom_service").input("Thing").run()
    at.text_input(key="custom__key").input("sk-new-" + "n" * 30)
    at.button(key="FormSubmitter:custom-Save to vault").click().run()
    assert any("already exists" in str(w.value) for w in at.warning)
    assert at.text_input(key="custom__key").value == "sk-new-" + "n" * 30   # not wiped
    at.checkbox(key="custom__replace").check()
    at.button(key="FormSubmitter:custom-Save to vault").click().run()
    assert vc.load_vault(PW)["thing"]["key"] == "sk-new-" + "n" * 30
    assert any("Saved ✓" in str(s.value) for s in at.success)
    assert at.text_input(key="custom__key").value == ""                   # cleared after success


def test_save_reloads_from_disk_first():
    vc.create_vault(PW)
    at = unlock(app())
    # another tab / the CLI adds a key after this session loaded the vault
    vc.save_vault(PW, {"from-cli": vc.make_entry("x" * 30, "Other", "x")})
    at.tabs[1].text_input(key="custom_service").input("Groq").run()
    at.text_input(key="custom__key").input("gsk_" + "g" * 40)
    at.button(key="FormSubmitter:custom-Save to vault").click().run()
    v = vc.load_vault(PW)
    assert set(v) == {"from-cli", "groq"} and v["groq"]["vendor"] == "groq"


def test_bad_expiry_date_does_not_break_the_tab():
    vc.create_vault(PW)
    e = vc.make_entry(KEY, "Anthropic Claude", "llm")
    e["expires"] = "not-a-date"
    vc.save_vault(PW, {"a": e})
    at = unlock(app())
    assert not at.exception
    assert any("isn't a valid date" in str(c.value) for c in at.main.caption)


def test_daily_check_off_warning_without_saved_password():
    vc.create_vault(PW)
    vc.save_vault(PW, {"a": vc.make_entry(KEY, "Anthropic Claude", "llm")})
    at = unlock(app())
    assert any("daily 9am key check is off" in str(w.value) for w in at.main.warning)


def test_customer_text_has_no_internal_tools():
    at = app()
    text = json.dumps([str(e.value) for el in (at.main.markdown, at.main.code, at.main.caption) for e in el])
    for word in ("NUC", "savvy", "Savvy", "catalog_scraper", "clipboard_washer", "Added this week"):
        assert word not in text, word


def test_price_text_only_when_it_reads_like_a_price():
    src = (ROOT / "keyvault_app.py").read_text(encoding="utf-8")
    ns = {}
    exec("from __future__ import annotations\nimport re\n" + src[src.index("# A price line"):src.index("# ---------- session")], ns)
    cp = ns["clean_price"]
    assert cp("$5/month") == "$5/month" and cp("from $0.50 per 1k requests") == "from $0.50 per 1k requests"
    assert cp("$0.0002/1k characters for conversation ingestion") is None
    assert cp("Free for everyone") is None and cp("") is None
