"""Leak scanner: finds keys, masks them, honours allowlists. Fake keys are built at runtime."""
import random
import string
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import leak_scan as ls  # noqa: E402

rng = random.Random(7)


def rand(n, alphabet=string.ascii_letters + string.digits):
    return "".join(rng.choice(alphabet) for _ in range(n))


FAKES = {
    "Anthropic": lambda: "sk-ant-api03-" + rand(40),
    "OpenAI": lambda: "sk-proj-" + rand(40),
    "GitHub": lambda: "ghp_" + rand(36),
    "Stripe": lambda: "sk_" + "live_" + rand(24),
    "AWS access key": lambda: "AKIA" + rand(16, string.ascii_uppercase + string.digits),
    "Google API key": lambda: "AIza" + rand(35),
    "Slack": lambda: "xoxb-" + rand(30),
    "xAI": lambda: "xai-" + rand(60),
    "Groq": lambda: "gsk_" + rand(48),
    "Hugging Face": lambda: "hf_" + rand(34),
    "SendGrid": lambda: "SG." + rand(22) + "." + rand(43),
    "Twilio": lambda: "SK" + rand(32, "0123456789abcdef"),
    "Mailgun": lambda: "key-" + rand(32),
    "Brevo (Sendinblue)": lambda: "xkeysib-" + rand(32),
    "Notion": lambda: "secret_" + rand(43),
    "DigitalOcean": lambda: "dop_v1_" + rand(64, string.ascii_letters + string.digits + "-_"),
    "Square": lambda: "sq0at-" + rand(40),
    "Linear": lambda: "lin_api_" + rand(24),
}


@pytest.mark.parametrize("provider", sorted(FAKES))
def test_each_provider_is_found_and_named(provider):
    secret = FAKES[provider]()
    hits = ls.scan_line(f'token = "{secret}"')
    assert [h[0] for h in hits][:1] == [provider]


def test_anthropic_is_not_reported_as_openai():
    hits = ls.scan_line("k=" + FAKES["Anthropic"]())
    assert [p for p, _ in hits] == ["Anthropic"]


def test_private_key_block():
    assert ls.scan_line("-----BEGIN " + "OPENSSH PRIVATE KEY-----")[0][0] == "Private key"


def test_generic_high_entropy_assignment_but_not_placeholders():
    assert ls.scan_line("MY_SERVICE_TOKEN=" + rand(32))[0][0].startswith("Generic")
    assert ls.scan_line("MY_SERVICE_TOKEN=your-token-goes-here-please") == []
    assert ls.scan_line("API_KEY=" + "a" * 32) == []


def test_mask_shows_only_last_four():
    s = FAKES["GitHub"]()
    assert ls.mask(s) == "****" + s[-4:] and s[:4] not in ls.mask(s) and s[5:-5] not in ls.mask(s)


def test_scan_path_stops_at_max_files(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}.txt").write_text("nothing here", encoding="utf-8")
    (tmp_path / "a_leak.env").write_text("GITHUB=" + FAKES["GitHub"]() + "\n", encoding="utf-8")
    with pytest.raises(ls.TooManyFiles) as e:
        ls.scan_path(tmp_path, max_files=3)
    assert e.value.scanned == 3 and len(e.value.hits) == 1
    assert len(ls.scan_path(tmp_path, max_files=100)) == 1


def test_scan_folder_skips_junk_and_reports_file_line(tmp_path):
    secret = FAKES["OpenAI"]()
    (tmp_path / "app.py").write_text("x = 1\nKEY = '" + secret + "'\n", encoding="utf-8")
    for d in (".git", "node_modules", ".venv"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "a.txt").write_text(secret, encoding="utf-8")
    (tmp_path / "img.png").write_bytes(b"\x89PNG\0" + secret.encode())
    (tmp_path / "big.txt").write_text("y" * (ls.MAX_BYTES + 1) + secret, encoding="utf-8")
    hits = ls.scan_path(tmp_path)
    assert [(h["where"], h["provider"]) for h in hits] == [("app.py:2", "OpenAI")]
    assert secret not in str(hits)


def test_allowlists(tmp_path):
    (tmp_path / "a.py").write_text("k = '" + FAKES["Groq"]() + "'  # keyscout:allow\n", encoding="utf-8")
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "f.txt").write_text(FAKES["Groq"](), encoding="utf-8")
    (tmp_path / ".keyscoutignore").write_text("# test data\nfixtures/\n", encoding="utf-8")
    assert ls.scan_path(tmp_path) == []


def test_exit_code(tmp_path, capsys):
    assert ls.main([str(tmp_path)]) == 0
    secret = FAKES["Stripe"]()
    (tmp_path / "s.env").write_text("STRIPE=" + secret, encoding="utf-8")
    assert ls.main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "s.env:1" in out and secret not in out


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    if subprocess.run(["git", "--version"], capture_output=True).returncode != 0:
        pytest.skip("git not installed")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "t@example.com")
    _git(tmp_path, "config", "user.name", "t")
    return tmp_path


def test_git_history_finds_a_deleted_key(repo):
    secret = FAKES["Hugging Face"]()
    (repo / "c.py").write_text("a = 1\nHF = '" + secret + "'\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "oops")
    (repo / "c.py").write_text("a = 1\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "remove")
    assert ls.scan_path(repo) == []
    hits = ls.scan_git_history(repo)
    assert len(hits) == 1 and hits[0]["where"].endswith("c.py:2") and secret not in str(hits)


def test_staged_only_and_hook_install(repo):
    (repo / "staged.py").write_text("K='" + FAKES["xAI"]() + "'\n", encoding="utf-8")
    (repo / "unstaged.py").write_text("K='" + FAKES["xAI"]() + "'\n", encoding="utf-8")
    _git(repo, "add", "staged.py")
    hits = ls.scan_staged(repo)
    assert [h["where"] for h in hits] == ["staged.py:1"]
    hook = ls.install_hook(repo)
    text = hook.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh") and "--staged" in text and ".venv/Scripts/python.exe" in text
