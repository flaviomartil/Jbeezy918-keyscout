"""App wiring for the leak scanner and .env import: masked results only, reload-before-save,
Free-limit upgrade prompt. Fake keys are built at runtime."""
import json
import random
import string
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import vault_core as vc  # noqa: E402

PW = "correct-horse-battery"


def rnd(n):
    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(n))


@pytest.fixture(autouse=True)
def tmpvault(tmp_path, monkeypatch):
    monkeypatch.setenv("API_COLLECTOR_DIR", str(tmp_path / "data"))
    for v in ("SAVVY_VAULT_PASSWORD", "KEYSCOUT_VAULT_PASSWORD"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(vc, "keychain_get", lambda: None)
    monkeypatch.setattr(vc, "keychain_set", lambda pw: True)
    return tmp_path


def app():
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(ROOT / "keyvault_app.py"), default_timeout=60).run()


def where(at, secret):
    out = []
    for kind in ("markdown", "code", "caption", "error", "success", "warning", "dataframe"):
        for i, e in enumerate(getattr(at.main, kind)):
            v = json.dumps(e.value.to_dict(), ensure_ascii=False) if kind == "dataframe" else str(e.value)
            if secret in v:
                out.append(f"{kind}[{i}]: " + v.replace(secret, "<SECRET>")[:200])
    return out


def page_text(at):
    parts = [str(e.value) for el in (at.main.markdown, at.main.code, at.main.caption, at.main.error,
                                    at.main.success, at.main.warning) for e in el]
    parts += [json.dumps(df.value.to_dict(), ensure_ascii=False) for df in at.main.dataframe]
    return " ".join(parts)


def scan(at, folder, history=False):
    at.text_input(key="scan_folder").input(str(folder))
    if history:
        at.checkbox(key="scan_history").check()
    at.button(key="FormSubmitter:leak_scan_form-Scan").click().run()
    assert not at.exception
    return at


def test_scan_finds_masked_keys_and_never_shows_raw(tmpvault):
    proj = tmpvault / "proj"
    proj.mkdir()
    secret = "ghp_" + rnd(36)
    (proj / "config.py").write_text(f'TOKEN = "{secret}"\n', encoding="utf-8")
    at = scan(app(), proj)
    text = page_text(at)
    assert "Found 1 possible key" in text and "****" + secret[-4:] in text
    assert secret not in text and secret[:8] not in text


def test_scan_git_history_and_clean_folder(tmpvault):
    repo = tmpvault / "repo"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    secret = "sk_test_" + rnd(30)
    (repo / "app.py").write_text(f"KEY = '{secret}'\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-qm", "oops")
    (repo / "app.py").write_text("KEY = os.environ['KEY']\n", encoding="utf-8")
    git("commit", "-qam", "fix")
    at = scan(app(), repo)
    assert "No keys found" in page_text(at)          # working tree is clean now
    at = scan(app(), repo, history=True)
    text = page_text(at)
    assert "Found 1 possible key" in text and "****" + secret[-4:] in text and secret not in text


def test_scan_refuses_home_and_missing(tmpvault):
    at = scan(app(), Path.home())
    assert "not your whole home folder" in page_text(at)
    at = scan(app(), tmpvault / "nope")
    assert "doesn't exist" in page_text(at)


def unlocked(vault=None):
    vc.create_vault(PW)
    if vault:
        vc.save_vault(PW, vault)
    at = app()
    at.sidebar.text_input[0].input(PW)
    next(b for b in at.sidebar.button if b.label == "Unlock").click().run()
    assert at.session_state.unlocked
    return at


def test_env_import_preview_then_save_with_reload(tmpvault):
    a, b = "sk-proj-" + rnd(40), "gsk_" + rnd(48)
    env = tmpvault / ".env"
    env.write_text(f"OPENAI_API_KEY={a}\nGROQ_API_KEY={b}\nDEBUG=true\n", encoding="utf-8")
    before = env.read_bytes()
    at = unlocked()
    at.text_input(key="env_path_0").input(str(env)).run()
    text = page_text(at)
    assert not where(at, a) and not where(at, b), where(at, a) + where(at, b)
    assert "••••" + a[-4:] in text
    assert "skip (not a key)" in text
    # another tab saves a key after this session loaded the vault
    vc.save_vault(PW, {"from-cli": vc.make_entry("x" * 30, "Other", "x")})
    next(btn for btn in at.main.button if btn.label == "Import 2 keys").click().run()
    assert not at.exception
    v = vc.load_vault(PW)
    assert set(v) == {"from-cli", "OPENAI_API_KEY", "GROQ_API_KEY"}
    assert v["OPENAI_API_KEY"]["vendor"] == "openai" and v["GROQ_API_KEY"]["service"] == "Groq"
    assert env.read_bytes() == before
    assert any("Imported 2 keys" in str(x.value) for x in at.success)



def test_how_to_shows_scanner_and_importer_commands():
    at = app()
    code = " ".join(str(c.value) for c in at.main.code)
    assert "leak_scan.py" in code and "--git-history" in code and "--install-hook" in code
    assert "env_import.py" in code and "--apply" in code
