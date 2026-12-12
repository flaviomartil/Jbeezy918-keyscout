"""Key monitor must only ever send a key to the vendor that issued it."""
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import key_monitor as km  # noqa: E402

A40 = "a" * 40


def entry(service, key, **kw):
    return {"service": service, "key": key, **kw}


@pytest.mark.parametrize("service,key,want", [
    ("OpenAI", "sk-proj-" + A40, "openai"),
    ("Anthropic Claude", "sk-ant-api03-" + A40, "anthropic"),
    ("GitHub", "ghp_" + "b" * 36, "github"),
    ("GitHub", "github_pat_" + "c" * 60, "github"),
    ("Stripe", "sk_test_" + "d" * 24, "stripe"),
    ("Stripe", "sk_live_" + "d" * 24, "stripe"),
    ("Google Gemini / AI Studio", "AIza" + "e" * 35, "gemini"),
    ("Groq", "gsk_" + A40, "groq"),
    ("Deepgram", "f" * 40, "deepgram"),                # no known prefix: exact service name decides
    ("OpenAI Embeddings", "sk-proj-" + A40, "openai"),  # really an OpenAI key, by its prefix
])
def test_routes_to_the_issuing_vendor(service, key, want):
    assert km.route(entry(service, key))[0] == want


@pytest.mark.parametrize("service,key,want", [
    ("Cerebras", "csk-" + A40, "cerebras"),
    ("Fireworks AI", "f" * 40, "fireworks"),        # no known prefix: exact service name decides
    ("GitLab", "glpat-" + A40, "gitlab"),
    ("DigitalOcean", "dop_v1_" + A40, "digitalocean"),
    ("Vercel", "v" * 40, "vercel"),
    ("Netlify", "n" * 40, "netlify"),
    ("Notion", "ntn_" + A40, "notion"),
    ("Airtable", "a" * 40, "airtable"),
    ("npm", "npm_" + A40, "npm"),
    ("Supabase", "sbp_" + A40, "supabase"),
])
def test_new_providers_route_to_their_vendor(service, key, want):
    assert km.route(entry(service, key))[0] == want


def test_new_providers_have_a_read_only_get_check():
    for vendor in ("cerebras", "fireworks", "gitlab", "digitalocean", "vercel",
                   "netlify", "notion", "airtable", "npm", "supabase"):
        url, hdr = km.CHECKS[vendor]
        assert url.startswith("https://") and "{key}" not in url
        assert hdr("test-key")


@pytest.mark.parametrize("service,key", [
    ("Azure OpenAI", "0123456789abcdef" * 2),   # Azure is not OpenAI
    ("claudecookie", "x" * 40),                  # substring "claude" no longer matches
    ("DeepSeek", "sk-" + "0" * 32),              # bare sk- proves nothing
    ("Google Maps Platform", "AIza" + "e" * 35),  # Google key, but not a Gemini one
    ("Some New API", "whatever-key-1234567890"),
])
def test_unknown_vendor_is_expiry_only(service, key):
    vendor, why = km.route(entry(service, key))
    assert vendor is None and "expiry only" in why


@pytest.mark.parametrize("service,key,owner", [
    ("OpenAI", "sk-ant-api03-" + A40, "anthropic"),
    ("Anthropic Claude", "sk-proj-" + A40, "openai"),
    ("Stripe", "ghp_" + "b" * 36, "github"),
    ("Stripe", "pk_live_" + "d" * 24, "stripe publishable"),
    ("GitHub", "sk_live_" + "d" * 24, "stripe"),
])
def test_never_sends_a_key_whose_prefix_belongs_to_another_vendor(service, key, owner, monkeypatch):
    sent = []
    monkeypatch.setattr(km.requests, "get", lambda *a, **k: sent.append(a) or None)
    res = km.check_vault({"k": entry(service, key)})["k"]
    assert sent == [] and res["status"] == "no live check" and res["vendor"] is None
    assert owner in res["detail"] and "not sent" in res["detail"]


def test_vault_name_is_not_used_for_routing():
    # A vault entry named "openai-backup" holding an Azure key must not go to OpenAI.
    assert km.vendor_for("openai-backup", entry("Azure OpenAI", "f" * 32)) is None


def test_saved_vendor_wins_over_service_name():
    assert km.route(entry("My LLM", "x" * 30, vendor="mistral"))[0] == "mistral"


def test_mac_notify_passes_text_as_argv(monkeypatch):
    calls = []
    monkeypatch.setattr(km.sys, "platform", "darwin")
    monkeypatch.setattr(km.subprocess, "run", lambda cmd, **kw: calls.append((cmd, kw)))
    evil = 'x" with title "y"\ndo shell script "touch /tmp/pwned'
    km.notify([evil])
    cmd, _ = calls[0]
    assert cmd[-2] == evil and cmd[-1] == km.TITLE
    assert all(evil not in part for part in cmd[:-2])


def test_windows_notify_is_hidden_and_text_in_env(monkeypatch):
    calls = []
    monkeypatch.setattr(km.sys, "platform", "win32")
    monkeypatch.setattr(km.subprocess, "CREATE_NO_WINDOW", 0x08000000, raising=False)
    monkeypatch.setattr(km.subprocess, "run", lambda cmd, **kw: calls.append((cmd, kw)))
    km.notify(["k: expiring soon"])
    cmd, kw = calls[0]
    assert "-WindowStyle" in cmd and cmd[cmd.index("-WindowStyle") + 1] == "Hidden"
    assert kw["creationflags"] == 0x08000000
    assert kw["env"]["KS_MSG"] == "k: expiring soon" and "k: expiring soon" not in " ".join(cmd)


def test_notify_failure_never_raises(monkeypatch):
    def boom(*a, **k):
        raise subprocess.SubprocessError("no popup")
    monkeypatch.setattr(km.subprocess, "run", boom)
    km.notify(["x"])


def test_resolver_runs_command_and_returns_its_exit_code_on_windows(tmp_path, monkeypatch):
    import resolve_key as rk
    monkeypatch.setattr(rk.sys, "platform", "win32")
    monkeypatch.setattr(rk, "resolve", lambda name, password=None: "sk-test-value")
    seen = {}

    def fake_run(cmd, env):
        seen.update(cmd=cmd, val=env["MY_KEY"])
        return subprocess.CompletedProcess(cmd, 7)
    monkeypatch.setattr(rk.subprocess, "run", fake_run)
    monkeypatch.setattr(rk.os, "execvpe", lambda *a: pytest.fail("execvpe used on Windows"))
    assert rk.main(["k", "--env", "MY_KEY", "--", "tool", "--flag"]) == 7
    assert seen == {"cmd": ["tool", "--flag"], "val": "sk-test-value"}
