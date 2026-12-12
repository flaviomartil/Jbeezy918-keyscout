import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import provider_tiers as pt  # noqa: E402

ROWS = [
    {"name": "OpenRouter", "key_page_url": "https://openrouter.ai/keys", "tier": "free_limited",
     "free_limit": "50 requests/day", "source_url": "https://openrouter.ai/pricing", "checked": "2026-10-21"},
    {"name": "DeepSeek", "key_page_url": "https://x/k", "tier": "paid", "source_url": "s", "checked": "2026-10-21"},
    {"name": "OpenAI", "key_page_url": "https://x/o", "tier": "check", "source_url": "s", "checked": "2026-10-21"},
    {"name": "Google Gemini", "key_page_url": "https://x/g", "tier": "free", "aliases": ["Bard"],
     "source_url": "s", "checked": "2026-10-21"},
]


class FakeSt:
    def __init__(self):
        self.calls = []

    def markdown(self, *a, **k):
        self.calls.append(("md", a, k))

    def link_button(self, *a, **k):
        self.calls.append(("btn", a, k))


def idx(tmp_path):
    p = tmp_path / "t.json"
    p.write_text(json.dumps(ROWS))
    return pt.load(p)


def test_match_name_alias_case(tmp_path):
    i = idx(tmp_path)
    assert pt.match("openrouter", i)["name"] == "OpenRouter"
    assert pt.match("Gemini", i)["name"] == "Google Gemini"
    assert pt.match("Bard", i)["name"] == "Google Gemini"
    assert pt.match("Unknown Co", i) is None
    assert pt.match("", i) is None


def test_badges(tmp_path):
    i = idx(tmp_path)
    b = pt.badge_html(pt.match("OpenRouter", i))
    assert "Free with limits: 50 requests/day" in b and "#f0ad00" in b and "Checked: 2026-10-21" in b
    assert "Paid" in pt.badge_html(pt.match("DeepSeek", i))
    c = pt.badge_html(pt.match("OpenAI", i))
    assert "not verified yet" in c and "transparent" in c
    assert "#1f9d55" in pt.badge_html(pt.match("Google Gemini", i))


def test_badge_escapes_html():
    b = pt.badge_html({"tier": "free_limited", "free_limit": "<script>x</script>", "source_url": '"><b>'})
    assert "<script>" not in b and "&lt;script&gt;" in b


def test_render_unknown_draws_nothing(tmp_path):
    s = FakeSt()
    assert pt.render(s, "Nope", idx(tmp_path), "k") is False
    assert s.calls == []


def test_render_known(tmp_path):
    s = FakeSt()
    assert pt.render(s, "OpenRouter", idx(tmp_path), "k1") is True
    btn = [c for c in s.calls if c[0] == "btn"][0]
    assert btn[1][:2] == ("Get a key", "https://openrouter.ai/keys")


def test_missing_or_bad_file(tmp_path):
    assert pt.load(tmp_path / "none.json") == {}
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert pt.load(bad) == {}


def test_shipped_data_valid():
    i = pt.load()
    if not i:  # data file is shipped beside the app
        return
    for row in i.values():
        assert row.get("tier") in pt.TIERS
        assert str(row.get("key_page_url", "")).startswith("https://")
