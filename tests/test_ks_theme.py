"""ks_theme: display-only styling stays safe and distinct."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ks_theme as kt  # noqa: E402


def _lum(hex_):
    r, g, b = (int(hex_[i:i + 2], 16) / 255 for i in (1, 3, 5))
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def _ratio(a, b):
    la, lb = sorted((_lum(a), _lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def test_text_colors_meet_wcag_aa():
    for c in (kt.ACCENT, kt.TEXT, kt.MUTED):
        assert _ratio(c, "#FFFFFF") >= 4.5
    assert _ratio(kt.ACCENT, kt.ACCENT_SOFT) >= 4.5  # selected tab


def test_pricing_badges_are_distinct_and_unknown_says_check():
    colors = [kt.PRICING_BADGE[k][0] for k in ("free", "free-tier", "paid", "unknown")]
    assert len(set(colors)) == 4
    assert kt.pricing_badge(None) == kt.pricing_badge("weird") == ":violet-badge[Check]"
    assert kt.pricing_badge("FREE") == ":green-badge[Free]"


def test_hero_escapes_html_and_inject_never_raises():
    out = []

    class St:
        def markdown(self, s, unsafe_allow_html=False):
            out.append(s)

        def html(self, s):
            raise RuntimeError("no st.html")

    kt.hero(St(), "<b>x</b>", "t & t", ["a<b"])
    assert "&lt;b&gt;x" in out[0] and "a&lt;b" in out[0]
    kt.inject(St())
    assert out[-1].startswith("\n<style>")
