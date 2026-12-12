"""env_import: parses .env files, masks values, never touches the .env, respects the plan limit."""
import random
import string
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import env_import as ei  # noqa: E402
import vault_core as vc  # noqa: E402

rng = random.Random(11)
PW = "test-" + "pw" * 6


def rand(n):
    return "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(n))


@pytest.fixture
def vault(tmp_path, monkeypatch):
    monkeypatch.setenv("API_COLLECTOR_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(vc, "master_password", lambda explicit=None: PW)
    monkeypatch.setattr(ei, "key_limit", lambda: None)
    vc.create_vault(PW)
    return tmp_path


def test_parse_handles_quotes_export_and_comments():
    text = ('# comment\n\nexport A_KEY="quoted value"\nB_TOKEN=\'single # not comment\'\n'
            'C_SECRET=bare  # trailing comment\nEMPTY=\nnot a line\n')
    assert ei.parse_env(text) == [("A_KEY", "quoted value"), ("B_TOKEN", "single # not comment"),
                                  ("C_SECRET", "bare")]


@pytest.mark.parametrize("name,value,want", [
    ("WHATEVER", "sk-ant-" + "x" * 30, "Anthropic"),
    ("ANTHROPIC_KEY", "sk-proj-" + "x" * 30, "OpenAI"),  # prefix beats the name
    ("GROQ_API_KEY", "abc", "Groq"),
    ("MY_THING_KEY", "abc", "My Thing Key"),
])
def test_guess_service(name, value, want):
    assert ei.guess_service(name, value) == want


def test_dry_run_masks_and_changes_nothing(vault, capsys):
    secret = "sk-proj-" + rand(40)
    env = vault / ".env"
    env.write_text(f"OPENAI_API_KEY={secret}\nDEBUG=true\n", encoding="utf-8")
    before = env.read_bytes()
    assert ei.main([str(env)]) == 0
    out = capsys.readouterr().out
    assert secret not in out and "****" + secret[-4:] in out and secret[:8] not in out and "Dry run: 1" in out
    assert vc.load_vault(PW) == {} and env.read_bytes() == before


def test_apply_adds_skips_duplicates_and_keeps_env(vault, capsys):
    a, b = "ghp_" + rand(36), "gsk_" + rand(48)
    env = vault / ".env"
    env.write_text(f"GITHUB_TOKEN={a}\nGROQ_API_KEY={b}\nCOPY_TOKEN={a}\n", encoding="utf-8")
    before = env.read_bytes()
    assert ei.main([str(env), "--apply"]) == 0
    v = vc.load_vault(PW)
    assert sorted(v) == ["GITHUB_TOKEN", "GROQ_API_KEY"]
    assert v["GITHUB_TOKEN"]["service"] == "GitHub" and v["GROQ_API_KEY"]["key"] == b
    assert ei.main([str(env), "--apply"]) == 0
    assert sorted(vc.load_vault(PW)) == ["GITHUB_TOKEN", "GROQ_API_KEY"]
    assert env.exists() and env.read_bytes() == before
    assert a not in capsys.readouterr().out


def test_plan_limit_is_respected(vault, monkeypatch):
    monkeypatch.setattr(ei, "key_limit", lambda: 10)
    vc.save_vault(PW, {f"k{i}": vc.make_entry(rand(30), "X", None) for i in range(9)})
    env = vault / ".env"
    env.write_text("".join(f"K{i}_KEY={rand(30)}\n" for i in range(3)), encoding="utf-8")
    ei.main([str(env), "--apply"])
    assert len(vc.load_vault(PW)) == 10


def test_key_limit_reads_license_core(monkeypatch):
    class FakeLc:
        @staticmethod
        def state():
            return {"limits": {"keys": 10}}
    monkeypatch.setattr(ei, "lc", FakeLc)
    assert ei.key_limit() == 10
    monkeypatch.setattr(ei, "lc", None)
    assert ei.key_limit() is None
