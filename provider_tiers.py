"""Provider key-page links and verified pricing tiers for the KeyScout directory.

Data lives in data/provider_tiers.json (each row: name, key_page_url, tier,
free_limit, source_url, checked). Providers not in the file get nothing shown.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path

DATA_PATH = Path(__file__).resolve().parent / "data" / "provider_tiers.json"

# Extra names the catalog may use for the same provider (normalized on load).
ALIASES = {
    "Google Gemini": ["Gemini", "Google AI Studio", "Gemini API", "Google Gemini API"],
    "NVIDIA NIM": ["NVIDIA", "NVIDIA API Catalog", "build.nvidia.com", "NVIDIA NIM API"],
    "xAI": ["Grok", "xAI Grok", "xAI API"],
    "Mistral": ["Mistral AI"],
    "OpenAI": ["OpenAI API"],
    "Anthropic": ["Claude", "Anthropic Claude", "Anthropic API"],
    "Together AI": ["Together", "TogetherAI"],
    "Fireworks AI": ["Fireworks"],
    "Hugging Face": ["HuggingFace", "Hugging Face Inference"],
    "Brave Search": ["Brave Search API", "Brave"],
    "SendGrid": ["Twilio SendGrid"],
    "Serper": ["Serper.dev", "Serper API"],
    "Tavily": ["Tavily API", "Tavily Search"],
    "Perplexity": ["Perplexity AI", "Perplexity API"],
    "Deepgram": ["Deepgram API"],
    "Cloudflare": ["Cloudflare API", "Cloudflare Workers AI"],
    "GitHub": ["GitHub API"],
}

TIERS = {
    "free": ("Free", "background:#1f9d55;color:#fff;border:1px solid #1f9d55;"),
    "free_limited": ("Free with limits", "background:#f0ad00;color:#222;border:1px solid #f0ad00;"),
    "paid": ("Paid", "background:#6b7280;color:#fff;border:1px solid #6b7280;"),
    "check": ("Check", "background:transparent;color:inherit;border:1px solid #9ca3af;"),
}


def norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def load(path: Path | None = None) -> dict[str, dict]:
    """Return {normalized name or alias: row}. Missing or bad file -> {}."""
    try:
        rows = json.loads(Path(path or DATA_PATH).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    index: dict[str, dict] = {}
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or not row.get("name"):
            continue
        names = [row["name"], *(row.get("aliases") or []), *ALIASES.get(row["name"], [])]
        for n in names:
            index.setdefault(norm(n), row)
    return index


def match(name: str, index: dict[str, dict]) -> dict | None:
    return index.get(norm(name)) if name else None


def badge_html(row: dict) -> str:
    tier = row.get("tier") if row.get("tier") in TIERS else "check"
    label, style = TIERS[tier]
    if tier == "free_limited" and row.get("free_limit"):
        label = f"{label}: {row['free_limit']}"
    tip = [f"Source: {row.get('source_url') or 'unknown'}", f"Checked: {row.get('checked') or 'unknown'}"]
    if tier == "check":
        tip.insert(0, "not verified yet")
    return (f'<span title="{html.escape(" | ".join(tip), quote=True)}" style="{style}'
            f'padding:2px 8px;border-radius:10px;font-size:0.8em;">{html.escape(label)}</span>')


def render(st, name: str, index: dict[str, dict], key: str) -> bool:
    """Draw badge + Get a key button. Returns False (draws nothing) if unknown."""
    row = match(name, index)
    if not row:
        return False
    st.markdown(badge_html(row), unsafe_allow_html=True)
    help_txt = f"Source: {row.get('source_url') or 'unknown'} · Checked: {row.get('checked') or 'unknown'}"
    if row.get("key_page_url"):
        st.link_button("Get a key", row["key_page_url"], help=help_txt, key=f"getkey_{key}")
    return True
