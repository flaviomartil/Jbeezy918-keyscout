#!/usr/bin/env python3
"""KeyScout look and feel: one CSS block plus two small helpers. Display only.

Keeps the familiar light layout (sidebar vault, tabs, expandable service rows) and makes it
cleaner: slate text on white, one indigo accent, card-style rows, pill tabs and a short hero.
Colors meet WCAG AA (4.5:1) for normal text on their backgrounds. Nothing here touches keys,
the vault or the network, and if styling ever fails the app still works with Streamlit defaults.
"""
from __future__ import annotations

ACCENT = "#4F46E5"      # indigo-600, 6.3:1 on white
ACCENT_SOFT = "#EEF2FF"  # indigo-50
TEXT = "#0F172A"        # slate-900, 17.9:1 on white
MUTED = "#475569"       # slate-600, 7.6:1 on white
BORDER = "#E2E8F0"      # slate-200
SURFACE = "#F8FAFC"     # slate-50

# Streamlit badge colors per catalog pricing label. Free / limited / paid / unknown stay distinct.
PRICING_BADGE = {
    "free": ("green", "Free"),
    "free-tier": ("orange", "Free tier"),
    "paid": ("gray", "Paid"),
    "unknown": ("violet", "Check"),
}

CSS = f"""
<style>
:root {{ --ks-accent:{ACCENT}; --ks-soft:{ACCENT_SOFT}; --ks-text:{TEXT}; --ks-muted:{MUTED};
        --ks-border:{BORDER}; --ks-surface:{SURFACE}; }}
html, body, .stMarkdown, .stTextInput input, .stButton button {{
  font-family: "Inter", ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }}
[data-testid="stIconMaterial"], .material-symbols-rounded {{ font-family: "Material Symbols Rounded" !important; }}
.block-container {{ padding-top: 3.5rem; padding-bottom: 3rem; max-width: 1280px; }}
[data-testid="stSidebar"] {{ background: var(--ks-surface); border-right: 1px solid var(--ks-border); }}
[data-testid="stSidebar"] h2 {{ font-size: .8rem; letter-spacing: .08em; text-transform: uppercase;
  color: var(--ks-muted); font-weight: 700; }}
/* hero */
.ks-hero {{ display:flex; align-items:center; gap:1rem; padding:1.25rem 1.5rem; margin-bottom:.75rem;
  border:1px solid var(--ks-border); border-radius:14px;
  background: linear-gradient(135deg, #FFFFFF 0%, var(--ks-soft) 100%); }}
.ks-hero .ks-logo {{ font-size:2rem; width:3rem; height:3rem; display:flex; align-items:center; justify-content:center;
  background:#fff; border:1px solid var(--ks-border); border-radius:12px; }}
.ks-hero h1 {{ margin:0; padding:0; font-size:1.75rem; font-weight:750; color:var(--ks-text); letter-spacing:-.02em; }}
.ks-hero p {{ margin:.15rem 0 0; color:var(--ks-muted); font-size:.95rem; }}
.ks-steps {{ display:flex; gap:.5rem; flex-wrap:wrap; margin-top:.6rem; }}
.ks-step {{ font-size:.8rem; color:var(--ks-text); background:#fff; border:1px solid var(--ks-border);
  border-radius:999px; padding:.2rem .65rem; }}
.ks-step b {{ color:var(--ks-accent); margin-right:.3rem; }}
/* tabs as pills */
.stTabs [data-baseweb="tab-list"] {{ gap:.35rem; border-bottom:1px solid var(--ks-border); padding-bottom:.35rem; }}
.stTabs [data-baseweb="tab"] {{ height:2.3rem; padding:0 .95rem; border-radius:8px; font-weight:600; color:var(--ks-muted); }}
.stTabs [data-baseweb="tab"]:hover {{ background:var(--ks-surface); color:var(--ks-text); }}
.stTabs [aria-selected="true"] {{ background:var(--ks-soft); color:var(--ks-accent) !important; }}
.stTabs [data-baseweb="tab-highlight"], .stTabs [data-baseweb="tab-border"] {{ display:none; }}
/* service rows as cards */
[data-testid="stExpander"] details {{ border:1px solid var(--ks-border); border-radius:12px; background:#fff;
  transition: border-color .15s, box-shadow .15s; }}
[data-testid="stExpander"] details:hover {{ border-color:#C7D2FE; box-shadow:0 2px 10px rgba(15,23,42,.06); }}
[data-testid="stExpander"] summary {{ padding:.7rem 1rem; }}
/* metrics as stat cards */
[data-testid="stMetric"] {{ background:#fff; border:1px solid var(--ks-border); border-radius:12px; padding:.85rem 1rem; }}
[data-testid="stMetricLabel"] p {{ color:var(--ks-muted); font-weight:600; }}
/* controls */
.stButton button, .stLinkButton a, .stFormSubmitButton button, .stDownloadButton button {{ border-radius:9px; font-weight:600; }}
.stTextInput input, [data-baseweb="select"] > div {{ border-radius:9px; }}
[data-testid="stDataFrame"] {{ border:1px solid var(--ks-border); border-radius:12px; overflow:hidden; }}
a:focus-visible, button:focus-visible {{ outline:2px solid var(--ks-accent); outline-offset:2px; }}
</style>
"""


def inject(st) -> None:
    """Add the KeyScout stylesheet once per page run. Never raises."""
    try:
        st.html(CSS)
    except Exception:  # older Streamlit without st.html
        try:
            st.markdown(CSS, unsafe_allow_html=True)
        except Exception:
            pass


def hero(st, title: str, tagline: str, steps: list[str]) -> None:
    """Header card: logo, product name, one-line promise and numbered how-it-works pills."""
    import html as _h
    pills = "".join(f'<span class="ks-step"><b>{i}</b>{_h.escape(s)}</span>' for i, s in enumerate(steps, 1))
    st.markdown(
        f'<div class="ks-hero"><div class="ks-logo">🔑</div><div><h1>{_h.escape(title)}</h1>'
        f'<p>{_h.escape(tagline)}</p><div class="ks-steps">{pills}</div></div></div>',
        unsafe_allow_html=True,
    )


def pricing_badge(pricing: str | None) -> str:
    """Streamlit markdown badge for a catalog pricing label, e.g. ':green-badge[Free]'."""
    color, text = PRICING_BADGE.get((pricing or "unknown").lower(), ("violet", "Check"))
    return f":{color}-badge[{text}]"
