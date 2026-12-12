#!/usr/bin/env python3
"""
KeyScout — find any API, keep every key safe in an encrypted vault on this computer.
Run with: streamlit run keyvault_app.py   (or double-click the Desktop launcher)
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import date
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_core as vc  # noqa: E402
import key_monitor as km  # noqa: E402
import license_core as lic  # noqa: E402
import clipboard_guard as cg  # noqa: E402
import leak_scan as ls  # noqa: E402
import env_import as ei  # noqa: E402
import catalog_update as cu  # noqa: E402
import ks_extras as kx  # noqa: E402
import provider_tiers as pt  # noqa: E402
import ks_theme as kt  # noqa: E402

APP_DIR = Path(__file__).resolve().parent
CATALOG_PATH = APP_DIR / "catalog.json"
OVERLAY_PATH = APP_DIR / "pricing_overlay.json"  # price labels and fixes layered over the catalog
AFFILIATE_PATH = APP_DIR / "affiliates.json"     # partner sign-up links (see affiliate.py)
CURATED_PATH = APP_DIR / "curated_top.json"      # hand-picked Top picks + corrected rows; wins over both above
PAGE_SIZE = 40
PRICINGS = ["all", "free", "free-tier", "paid", "unknown"]
SCAN_MAX_FILES = 20_000  # a project folder, not a whole disk
IDLE_MINUTES = max(1, int(os.environ.get("KEYSCOUT_IDLE_MINUTES", "15") or 15))
STORE = vc.credential_store()  # "macOS Keychain" / "Windows Credential Manager"

st.set_page_config(page_title="KeyScout", page_icon="🔑", layout="wide")
kt.inject(st)


# ---------- catalog ----------
def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def apply_overlays(catalog: list[dict], overlay: dict, affiliates: dict) -> list[dict]:
    """Layer pricing labels, link fixes and partner links over the catalog."""
    aff = {k.lower(): v for k, v in affiliates.items()}
    out = []
    for item in catalog:
        item = dict(item)
        o = overlay.get(item["name"].lower())
        if o:
            if o.get("pricing") and o["pricing"] != "unknown":
                item["pricing"] = o["pricing"]
                item["pricing_by"] = f"AI-read {o.get('checked', '')}" + (" (from memory)" if o.get("basis") == "knowledge" else "")
            if o.get("free_limit") and (not item.get("free_limit") or o.get("basis") == "page"):
                item["free_limit"] = o["free_limit"]
            for k in ("starting_price", "best_for", "key_url", "signup_url", "pricing_url", "docs_url", "link_type",
                      "category", "description", "free_limit"):
                if o.get(k) and (k != "free_limit" or o.get("basis") == "curated"):
                    item[k] = o[k]
            for k in o.get("hide", []):  # e.g. a scraped price line that isn't a real price
                item.pop(k, None)
        a = aff.get(item["name"].lower())
        if a and str(a.get("url", "")).startswith("https://"):
            item["affiliate_url"] = a["url"]
        out.append(item)
    return out


def apply_curated(catalog: list[dict], curated: dict) -> list[dict]:
    """Hand-checked fields replace scraped/AI ones; curated providers missing from the
    catalog are added. Partner links (affiliate_url) are kept."""
    fixes = {k.lower(): (k, v) for k, v in curated.get("providers", {}).items()}
    out, seen = [], set()
    for item in catalog:
        name, f = fixes.get(item["name"].lower(), (None, None))
        if f:
            item = {**item, **{k: v for k, v in f.items() if k != "hide"}, "name": name, "source": "curated"}
            item.pop("pricing_by", None)
            for k in ("signup_url", "pricing_url", "docs_url", "free_limit"):  # curated rows own their links
                if k not in f:
                    item.pop(k, None)
            for k in f.get("hide", []):
                item.pop(k, None)
            seen.add(item["name"].lower())
        out.append(item)
    for name, f in curated.get("providers", {}).items():
        if name.lower() not in seen:
            out.append({"name": name, "category": f.get("category", "other"), "description": f.get("description", ""),
                        **{k: v for k, v in f.items() if k != "hide"}, "source": "curated"})
    return out


@st.cache_data
def load_catalog(mtime: float) -> list[dict]:  # mtime busts the cache after a refresh
    path = cu.catalog_path()  # the newest signed list we've downloaded, else the one we shipped with
    if not path.exists():
        return []
    cat = apply_overlays(json.loads(path.read_text(encoding="utf-8")), _read_json(OVERLAY_PATH, {}),
                         _read_json(AFFILIATE_PATH, {}))
    return apply_curated(cat, load_curated(mtime))


@st.cache_data
def load_curated(mtime: float) -> dict:
    return _read_json(CURATED_PATH, {})


def catalog_mtime() -> float:
    return sum(p.stat().st_mtime for p in (cu.catalog_path(), OVERLAY_PATH, AFFILIATE_PATH, CURATED_PATH) if p.exists())


# what people type -> words the catalog actually uses
SYNONYMS = {
    "sms": ["sms", "messaging"], "payments": ["payment", "billing", "checkout"],
    "payment": ["payment", "billing", "checkout"], "maps": ["map", "geocod", "routing"], "map": ["map", "geocod"],
    "stocks": ["stock", "finance", "market data"], "stock": ["stock", "finance", "market data"],
    "llm": ["llm", "gpt", "language model", "chat completion"], "ai": ["ai", "llm", "machine-learning", "model"],
    "email": ["email", "mail", "smtp"], "voice": ["voice", "speech", "tts", "text-to-speech"],
    "tts": ["tts", "text-to-speech", "voice", "speech"], "translation": ["translat"], "translate": ["translat"],
    "image": ["image", "vision", "photo"], "scraper": ["scrap", "crawl"], "scraping": ["scrap", "crawl"],
    "search": ["search", "serp"], "crypto": ["crypto", "blockchain", "ethereum", "bitcoin"],
}


# Widely used leaders get a small boost so a search for "sms" shows Twilio before niche tools.
# Ranking only; partner links never affect it. Edit freely.
LEADERS = {
    "twilio", "vonage", "plivo", "messagebird", "stripe", "paypal developer", "square", "lemon squeezy", "adyen",
    "sendgrid", "mailgun", "postmark", "resend", "amazon ses", "brevo", "openai", "anthropic claude",
    "google gemini / ai studio", "mistral ai", "groq", "cohere", "openrouter", "together ai", "google maps",
    "google maps platform", "mapbox", "here", "elevenlabs", "deepgram", "assemblyai", "polygon.io", "alpha vantage",
    "finnhub", "serpapi", "serper", "brave search api", "firecrawl", "apify", "scrapingbee", "deepl api",
    "replicate", "stability ai", "openweathermap", "weatherapi", "visual crossing", "auth0", "algolia",
}


def relevance(item: dict, words: list[str]) -> int:
    name = item.get("name", "").lower()
    cat = item.get("category", "").lower()
    score = 0
    for w in words:
        alts = SYNONYMS.get(w, [w])
        score += 5 if any(a in name for a in alts) else 6 if any(a in cat for a in alts) else 1
    desc = item.get("description", "").lower()
    score += sum(2 for w in words if re.search(r"\b" + re.escape(w) + r"\b", desc))
    score += 4 if item.get("name", "").lower() in LEADERS else 0
    score += {"curated": 4, "ai-seed": 3}.get(item.get("source", ""), 0)
    score += 2 if item.get("link_type") == "key page" else 0
    return score


def filter_catalog(catalog: list[dict], query: str, category: str, pricing: str, country: str = "all") -> list[dict]:
    words = query.lower().split()
    out = []
    for item in catalog:
        if country != "all" and item.get("country", "global") != country:
            continue
        if category != "all" and item.get("category") != category:
            continue
        if pricing != "all" and item.get("pricing", "unknown") != pricing:
            continue
        text = " ".join(
            str(item.get(k, "")) for k in ("name", "description", "category", "notes", "auth", "free_limit")
        ).lower()
        if all(any(re.search(r"\b" + re.escape(alt), text) for alt in SYNONYMS.get(w, [w])) for w in words):  # word starts, so "voice" skips "invoice"
            out.append(item)
    out.sort(key=lambda i: (-relevance(i, words), i.get("name", "").lower()))
    return out


def curated_key(query: str, curated: dict) -> str | None:
    q = " ".join(query.lower().split())
    picks = curated.get("picks", {})
    if q in picks:
        return q
    return curated.get("aliases", {}).get(q)


def top_picks(results: list[dict], query: str = "", catalog: list[dict] | None = None,
              curated: dict | None = None) -> dict[str, list[dict]]:
    """Three per price level. A hand-picked list wins for common searches (sms, llm, email…);
    anything else falls back to relevance order."""
    key = curated_key(query, curated or {}) if query else None
    if key and catalog is not None:
        by_name = {i["name"]: i for i in catalog}
        chosen = curated["picks"][key]
        return {t: [by_name[n] for n in chosen.get(t, []) if n in by_name][:3] for t in ("free", "free-tier", "paid")}
    return {p: [r for r in results if r.get("pricing") == p][:3] for p in ("free", "free-tier", "paid")}


# A price line is shown only if it reads like a price ("$5/month", "from $0.50 per 1k").
_PRICE = re.compile(r"^(from |starts at |starting at )?(\$|€|£)\s?\d[\d,.]*( ?(/|per) ?[\w .-]{1,24})?( and up)?$", re.I)


def clean_price(text) -> str | None:
    text = " ".join(str(text or "").split())
    return text if text and len(text) <= 40 and _PRICE.match(text) else None


def comparison_rows(picks: dict[str, list[dict]]) -> list[dict]:
    """The side-by-side table under Top picks: what you get free, what paid starts at, who it's for."""
    names = {"free": "Free", "free-tier": "Free plan + paid", "paid": "Paid"}
    return [{"Price level": names[t], "Service": i["name"], "Free includes": i.get("free_limit") or "-",
             "Paid from": clean_price(i.get("starting_price")) or "-", "Best for": i.get("best_for") or (i.get("description") or "")[:60],
             "Key link": i.get("link_type") or "-"} for t in ("free", "free-tier", "paid") for i in picks[t]]


def compare_rows(items: list[dict]) -> list[dict]:
    """Side-by-side rows for the Compare view: one row per free / free-tier service,
    showing its free limit, paid starting price and key link so similar APIs can be
    compared at a glance."""
    return [{"Service": i["name"], "Pricing": i.get("pricing", "unknown"),
             "Free includes": i.get("free_limit") or "-",
             "Paid from": clean_price(i.get("starting_price")) or "-",
             "Best for": i.get("best_for") or (i.get("description") or "")[:60],
             "Key link": i.get("key_url") or "-"} for i in items]


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:30]


# ---------- session ----------
@st.cache_resource
def _start_catalog_update() -> bool:
    """Once per app start, in the background: fetch a newer signed API list if one is due
    (monthly on Free, daily on Plus). The page picks it up on the next interaction."""
    import threading
    threading.Thread(target=cu.update, daemon=True).start()
    return True


ss = st.session_state
ss.setdefault("unlocked", False)
ss.setdefault("password", "")
ss.setdefault("vault", {})
ss.setdefault("page", 1)
ss.setdefault("flash", None)
if "license_checked" not in ss:  # once per session, at most once a day; never blocks the vault
    ss.license_checked = lic.check()


def lock() -> None:
    ss.unlocked, ss.password, ss.vault, ss.confirm_del = False, "", {}, None


# Auto-lock: the password lives only in this session, and only until N idle minutes pass.
if ss.unlocked and time.time() - ss.get("last_active", time.time()) > IDLE_MINUTES * 60:
    lock()
    ss.flash = ("info", f"Locked after {IDLE_MINUTES} idle minutes. Enter your master password to unlock.")
ss.last_active = time.time()


@st.fragment(run_every=60)
def _idle_watch() -> None:
    """Locks an open-but-untouched tab without waiting for the next click. Fragment runs
    don't count as activity, so the full rerun it triggers sees the real idle time."""
    if ss.unlocked and time.time() - ss.get("last_active", time.time()) > IDLE_MINUTES * 60:
        st.rerun(scope="app")


def unlock(pw: str, remember: bool) -> None:
    ss.vault = vc.load_vault(pw, upgrade=True)  # also re-wraps an older vault at today's KDF cost
    ss.password, ss.unlocked = pw, True
    if remember:
        vc.keychain_set(pw)


def update_vault(change) -> None:
    """Reload from disk, apply one change, save. Another tab or the CLI may have written the
    vault since this session loaded it; saving the stale copy would silently drop their keys."""
    fresh = vc.load_vault(ss.password)
    change(fresh)
    vc.save_vault(ss.password, fresh)
    ss.vault = fresh


def store(name: str, key: str, service: str, category: str | None) -> None:
    entry = vc.make_entry(key, service, category)
    vendor = km.vendor_from_service({"service": service})
    if vendor:
        entry["vendor"] = vendor  # fixed at save time; the monitor checks only this vendor

    def put(v: dict) -> None:
        v[name] = entry
    update_vault(put)


def key_form(form_id: str, default_name: str, service: str, category: str | None) -> None:
    """Shared save/replace form used by Discover and the custom-key box. Inputs are kept
    on a warning so a pasted key isn't lost; they clear only after a successful save."""
    k_name, k_key, k_rep = f"{form_id}__name", f"{form_id}__key", f"{form_id}__replace"
    if ss.pop(f"{form_id}__clear", False):
        ss[k_name], ss[k_key], ss[k_rep] = default_name, "", False
    with st.form(key=form_id, clear_on_submit=False, enter_to_submit=True):
        name = st.text_input("Vault name", value=default_name, key=k_name)
        key_val = st.text_input("Paste the API key", type="password", key=k_key)
        replace = st.checkbox("Replace if this name already exists", key=k_rep)
        if st.form_submit_button("Save to vault"):
            name = slug(name)
            if not name or not key_val.strip():
                st.error("Name and key are both required.")
            elif name in ss.vault and not replace:
                st.warning(f"`{name}` already exists. Tick Replace, or pick another name. Your pasted key is still here.")
            elif name not in ss.vault and not lic.can_add_key(len(ss.vault)):
                cap = lic.state()["limits"]["keys"]
                st.warning(f"Your plan holds {cap} keys. Your saved keys stay readable. "
                           f"Upgrade to Plus for 25, or replace an existing key.")
            else:
                try:
                    store(name, key_val.strip(), service, category)
                except vc.VaultError as e:
                    st.error(str(e))
                    return
                cleared = " It will be cleared from your clipboard in 45 seconds." if cg.schedule_clear(key_val) else ""
                ss[f"{form_id}__clear"] = True
                ss.flash = ("success", f"Saved ✓ `{name}` ({vc.mask(key_val.strip())}) is in your vault. "
                                       f"Find it in My Vault.{cleared}")
                st.rerun()


def read_clipboard() -> str:
    """macOS clipboard text, or "" if unavailable (other OS, empty, or not text)."""
    import subprocess
    try:
        return subprocess.run(["pbpaste"], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def clear_clipboard() -> None:
    import subprocess
    try:
        subprocess.run(["pbcopy"], input="", text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass


def store_from_clipboard() -> None:
    """Joe 2026-10-25: one button that takes the key straight off the clipboard. The service
    is guessed from the key's prefix; the name gets a number if it's taken, never overwrites."""
    val = read_clipboard()
    if not val:
        ss.flash = ("info", "Your clipboard is empty. Copy the key first, then click Store key.")
        return
    if len(val) < 12 or len(val) > 4000 or any(c.isspace() for c in val):
        ss.flash = ("info", "That doesn't look like a key (it's empty, too short, or has spaces). Nothing was saved.")
        return
    if any(d.get("key") == val for d in ss.vault.values() if isinstance(d, dict)):
        clear_clipboard()
        ss.flash = ("info", f"That key ({vc.mask(val)}) is already in your vault. Clipboard wiped.")
        return
    if not lic.can_add_key(len(ss.vault)):
        ss.flash = ("info", f"Your plan holds {lic.state()['limits']['keys']} keys. Upgrade to Plus for 25.")
        return
    service = ei.guess_service("", val) or "Unknown service"
    base = slug(service) or "key"
    name, n = base, 2
    while name in ss.vault:
        name, n = f"{base}_{n}", n + 1
    try:
        store(name, val, service, None)
    except vc.VaultError as e:
        ss.flash = ("info", str(e))
        return
    clear_clipboard()
    ss.flash = ("success", f"Saved ✓ `{name}` ({vc.mask(val)}) is in your vault. Clipboard wiped. "
                           f"Rename it in My Vault if the service guess is wrong.")


# ---------- sidebar ----------
with st.sidebar:
    st.header("Vault")
    remember_label = f"Save it in {STORE} for the daily key check and command-line tools"
    remember_help = ("The app itself always asks for your master password. The saved copy is used only by "
                     "the daily key check and resolve_key.py, which run without a window.")
    if ss.unlocked:
        st.success(f"Unlocked · **{len(ss.vault)}** keys")
        st.caption(f"Locks itself after {IDLE_MINUTES} idle minutes.")
        if st.button("📋 Store key from clipboard", type="primary", width="stretch",
                     help="Copy a key anywhere, click this. It's saved encrypted and wiped from the clipboard."):
            store_from_clipboard()
            st.rerun()
        if st.button("Lock vault", width="stretch"):
            lock()
            st.rerun()
        if vc.keychain_get() and st.button(f"Remove the password saved in {STORE}", width="stretch"):
            vc.keychain_clear()
            st.rerun()
    elif not vc.vault_exists():
        st.info(f"No vault yet. Pick a master password ({vc.MIN_PASSWORD}+ characters). It can't be recovered if lost.")
        with st.form("create_vault", enter_to_submit=True, border=False):
            p1 = st.text_input("New master password", type="password")
            p2 = st.text_input("Confirm", type="password")
            st.caption("Tip: a short sentence of 4+ words is easy to remember and hard to guess.")
            remember = st.checkbox(remember_label, value=False, help=remember_help)
            if st.form_submit_button("Create vault", width="stretch"):
                if p1 != p2:
                    st.error("Passwords don't match.")
                else:
                    try:
                        vc.create_vault(p1)
                        unlock(p1, remember)
                        ss.flash = ("success", f"Vault created. Password strength: {vc.password_hint(p1)}")
                        st.rerun()
                    except vc.VaultError as e:
                        st.error(str(e))
                        if p1:
                            st.caption(f"Strength: {vc.password_hint(p1)}")
    else:
        with st.form("unlock_vault", enter_to_submit=True, border=False):
            pwd = st.text_input("Master password", type="password")
            remember = st.checkbox(remember_label, value=False, help=remember_help)
            if st.form_submit_button("Unlock", type="primary", width="stretch"):
                try:
                    unlock(pwd, remember)
                    st.rerun()
                except vc.VaultError as e:
                    st.error(str(e))

    st.divider()
    st.caption("KeyScout is free and open source. No limits, no license.")

    st.divider()
    st.caption(f"Vault file: `{vc.vault_path()}`")
    st.caption("Back up vault.enc **and** vault.salt together.")


# ---------- main ----------
kt.hero(st, "KeyScout", "Find any API. Keep every key safe.",
        ["Find the API", "Open its key page", "Save the key here", "Use only the name in code"])
_idle_watch()
if not os.environ.get("KEYSCOUT_NO_CATALOG_UPDATE"):
    _start_catalog_update()
if ss.flash:
    kind, msg = ss.flash
    ss.flash = None
    (st.success if kind == "success" else st.info)(msg)
    if kind == "success":
        st.toast(msg.split(" is in your vault")[0].replace("`", ""))

# Joe 2026-10-25: "an easy-to-see search box right at the top". It sits above the tabs and
# drives Discover (the first, default tab), so results show right under it.
st.markdown("<style>div[data-testid='stTextInput']:has(input[aria-label='🔎 Search every API']) input"
            "{font-size:1.4rem;padding:0.9rem 1rem;border:2px solid #f5b301;border-radius:10px}</style>",
            unsafe_allow_html=True)
query = st.text_input("🔎 Search every API", placeholder="Type what you need: scraper, voice, llm, weather, sms, elevenlabs…",
                      key="top_search")
tab1, tab2, tab5, tab4, tab3, tab6 = st.tabs(["Discover", "My Vault", "Scan & import", "Directory", "How to use", "Compare"])

with tab1:
    catalog = load_catalog(catalog_mtime())
    categories = ["all"] + sorted({i.get("category", "other") for i in catalog})

    countries = ["all"] + sorted({i.get("country", "global") for i in catalog})
    c2, c3, c4 = st.columns(3)
    category = c2.selectbox("Category", categories)
    pricing = c3.selectbox("Pricing", PRICINGS)
    country = c4.selectbox("Country", countries)

    results = filter_catalog(catalog, query, category, pricing, country)
    pages = max(1, -(-len(results) // PAGE_SIZE))
    sig = (query, category, pricing, country)
    if ss.get("last_sig") != sig:  # new search -> back to page 1
        ss.page, ss.last_sig = 1, sig
    ss.page = min(ss.page, pages)

    def show(item: dict, idx: int, prefix: str) -> None:
        mine = [n for n, d in ss.vault.items() if d.get("service") == item["name"]] if ss.unlocked else []
        badge = " 🔐 in vault" if mine else ""
        label = f"**{item['name']}** {kt.pricing_badge(item.get('pricing'))} · {item.get('category', '')}{badge}"
        with st.expander(label):
            st.write(item.get("description", "").replace("`", ""))
            meta = []
            if item.get("best_for"):
                meta.append(f"Best for: {item['best_for']}")
            if clean_price(item.get("starting_price")):
                meta.append(f"Paid from: {clean_price(item['starting_price'])}")
            if item.get("pricing_by"):
                meta.append(f"Price level {item['pricing_by']}. Check Pricing before you buy.")
            if item.get("free_limit"):
                meta.append(f"Free: {item['free_limit']}")
            if item.get("notes"):
                meta.append(item["notes"])
            if item.get("auth"):
                meta.append(f"Auth: {item['auth']}")
            if item.get("country"):
                meta.append(f"Country: {item['country']}")
            if item.get("verified"):
                meta.append(f"Links checked {item['verified']}")
            for m in meta:
                st.caption(m)
            pt.render(st, item["name"], pt.load(), f"{prefix}_{idx}")
            kind = item.get("link_type", "key page")
            btn = {"key page": "Open key page", "dashboard": "Open dashboard (keys inside)",
                   "sign-up": "Sign up to get a key"}.get(kind, "Open site")
            cols = st.columns(4)
            cols[0].link_button(btn, item.get("key_url") or "#", width="stretch")
            if item.get("affiliate_url"):
                cols[1].link_button("Sign up (partner link)", item["affiliate_url"], width="stretch")
            elif item.get("signup_url") and item.get("signup_url") != item.get("key_url"):
                cols[1].link_button("Sign up", item["signup_url"], width="stretch")
            if item.get("pricing_url"):
                cols[2].link_button("Pricing", item["pricing_url"], width="stretch")
            if item.get("docs_url") and item.get("docs_url") != item.get("key_url"):
                cols[3].link_button("Docs", item["docs_url"], width="stretch")
            if ss.unlocked:
                key_form(f"{prefix}_{idx}", slug(item["name"]), item["name"], item.get("category"))
            else:
                st.caption("Unlock the vault to save a key for this service.")

    shown_in_picks: set = set()
    if query.strip() and pricing == "all":
        curated = load_curated(catalog_mtime())
        picks = top_picks(results, query, catalog, curated)
        shown_in_picks = {i["name"] for tier in picks.values() for i in tier}
        ckey = curated_key(query, curated)
        if any(picks.values()):
            st.markdown("#### Top picks")
            for col, (tier, title) in zip(st.columns(3), (("free", "🆓 Free"), ("free-tier", "🎁 Free tier"), ("paid", "💳 Paid"))):
                with col:
                    st.markdown(f"**{title}**")
                    gap = curated.get("gaps", {}).get(f"{ckey}|{tier}") if ckey else None
                    if gap:
                        st.caption(gap)
                    elif not picks[tier]:
                        st.caption("None found for this search.")
                    for j, item in enumerate(picks[tier]):
                        show(item, j, f"pick_{tier}")
            st.markdown("**How they differ**")
            st.dataframe(comparison_rows(picks), hide_index=True, width="stretch")
            st.caption("Price levels and prices are read from each provider's pricing page by a local AI model "
                       "and can be out of date. Open Pricing to confirm.")
            st.divider()

    st.write(f"**{len(results)}** matches of {len(catalog)} services")
    start = (ss.page - 1) * PAGE_SIZE
    for idx, item in enumerate(results[start : start + PAGE_SIZE], start=start):
        if item["name"] in shown_in_picks:  # already shown in Top picks above
            continue
        show(item, idx, "add")

    if pages > 1:
        p1, p2, p3 = st.columns([1, 2, 1])
        if p1.button("◀ Prev", disabled=ss.page <= 1, width="stretch"):
            ss.page -= 1
            st.rerun()
        p2.markdown(f"<div style='text-align:center'>Page {ss.page} of {pages}</div>", unsafe_allow_html=True)
        if p3.button("Next ▶", disabled=ss.page >= pages, width="stretch"):
            ss.page += 1
            st.rerun()

with tab2:
    if not ss.unlocked:
        st.info("Unlock the vault in the sidebar to view and manage keys.")
    else:
        with st.expander("➕ Add a key for a service that isn't in the catalog"):
            svc = st.text_input("Service name", key="custom_service")
            if svc:
                key_form("custom", slug(svc), svc, "other")
        if not ss.vault:
            st.info("Vault is empty. Add keys from the Discover tab.")
        mon = {n: r for n, r in _read_json(km.status_path(), {}).items() if n in ss.vault}  # drop deleted keys
        if ss.vault:
            mc1, mc2 = st.columns([1, 3])
            if mc1.button("🩺 Check all keys now", width="stretch"):
                with st.spinner("Checking each key against its provider (read-only, no cost)…"):
                    mon = km.check_vault(ss.vault)
                    km.write_status(mon)
            bad = km.problems(mon) if mon else []
            mc2.caption((f"⚠️ {len(bad)} need attention: " + "; ".join(bad)) if bad else
                        (f"All checked keys OK · last check {max(r['checked'] for r in mon.values())}" if mon else
                         "Not checked yet. The daily monitor runs at 9am, or check now."))
            if not (vc.keychain_get() or os.environ.get(vc.PASSWORD_ENV) or os.environ.get(vc.LEGACY_PASSWORD_ENV)):
                st.warning(f"The daily 9am key check is off: it can't open your vault without the password "
                           f"saved in {STORE}. Lock the vault, then tick \"Save it in {STORE}\" when you unlock. "
                           f"Check now still works.")
        icons = {"working": "🟢", "not working": "🔴", "expired": "🔴", "unreachable": "🟠", "unknown": "🟠", "no live check": "⚪"}
        for name, data in sorted(ss.vault.items()):
            key = data["key"] if isinstance(data, dict) else data
            r = mon.get(name, {})
            exp_note = {"expired": " · ⛔ expired", "expiring soon": f" · ⏳ expires in {r.get('days_left')}d"}.get(r.get("expiry", ""), "")
            with st.expander(f"{icons.get(r.get('status'), '⚪')} `{name}` — {data.get('service', '')}  ·  {vc.mask(key)}{exp_note}"):
                st.write(f"**Category:** {data.get('category') or '-'}   **Added:** {data.get('added') or '-'}")
                if r:
                    st.caption(f"Status: {r['status']} · {r['detail']} · checked {r['checked']}")
                cur = data.get("expires")
                try:
                    cur_date = date.fromisoformat(cur) if cur else None
                except (TypeError, ValueError):
                    cur_date = None  # a hand-edited or damaged date shouldn't break the whole tab
                    st.caption(f"Saved expiry date `{cur}` isn't a valid date; pick it again.")
                ec1, ec2 = st.columns([2, 1])
                new_exp = ec1.date_input("Expires on (optional)", value=cur_date,
                                         key=f"exp_{name}", format="YYYY-MM-DD")
                if ec2.button("Save date", key=f"saveexp_{name}"):
                    def set_exp(v: dict, n=name, d=new_exp) -> None:
                        if n in v:
                            v[n]["expires"] = d.isoformat() if d else None
                    update_vault(set_exp)
                    ss.flash = ("success", f"Saved ✓ expiry for `{name}`: {new_exp or 'none'}")
                    st.rerun()
                st.code(f'from resolve_key import resolve\nkey = resolve("{name}")', language="python")
                if st.button(f"Delete {name}", key=f"del_{name}"):
                    ss.confirm_del = name
                if ss.get("confirm_del") == name:
                    st.warning(f"Delete `{name}` permanently?")
                    y, n = st.columns(2)
                    if y.button("Yes, delete", key=f"yes_{name}", type="primary"):
                        update_vault(lambda v, n=name: v.pop(n, None))
                        ss.confirm_del = None
                        st.rerun()
                    if n.button("Cancel", key=f"no_{name}"):
                        ss.confirm_del = None
                        st.rerun()

with tab5:
    st.subheader("Scan a folder for leaked keys")
    st.caption("Looks through the text files in a folder on this computer for API keys left in code, config "
               "or .env files. Nothing is uploaded anywhere. Results show only the last 4 characters of each key.")
    with st.form("leak_scan_form", enter_to_submit=True, border=False):
        folder = st.text_input("Folder to scan", key="scan_folder",
                               placeholder=str(Path.home() / ("Documents\\my-project" if sys.platform == "win32" else "code/my-project")))
        whole = st.checkbox("Scan my whole computer (find every .env file and leaked key)", key="scan_whole",
                            help="Checks every file in your home folder. Slower, but finds keys you forgot about. "
                                 "Nothing leaves this computer.")
        want_history = st.checkbox("Also scan git history (every past commit)", key="scan_history")
        go = st.form_submit_button("Scan", type="primary")
    if go and whole:
        kx.run_whole_scan(st, ss)
    elif go:
        raw = folder.strip().strip('"').strip("'")
        target = Path(raw).expanduser() if raw else None
        if not target:
            st.error("Type the path of a project folder first.")
        elif not target.exists():
            st.error("That folder doesn't exist on this computer.")
        elif target.resolve() in (Path.home().resolve(), Path(target.resolve().anchor)):
            st.warning("Pick a project folder, not your whole home folder or drive.")
        else:
            result = {"folder": str(target.resolve()), "capped": False, "history": None}
            with st.spinner("Scanning…"):
                try:
                    hits = ls.scan_path(target, max_files=SCAN_MAX_FILES)
                except ls.TooManyFiles as e:
                    hits, result["capped"] = e.hits, True
                if want_history:
                    if (target / ".git").exists():
                        try:
                            hits += ls.scan_git_history(target.resolve())
                            result["history"] = "scanned"
                        except (SystemExit, OSError) as e:  # git missing or unhappy; files were still scanned
                            result["history"] = f"couldn't read git history ({e})"
                    else:
                        result["history"] = "not a git repository, so there's no history to scan"
            result["hits"] = hits
            ss.scan_result = result
            ss.whole_result = None
    res = ss.get("scan_result")
    if res:
        hits = res["hits"]
        if res["capped"]:
            st.warning(f"Stopped after {SCAN_MAX_FILES:,} files. Scan a smaller folder to check the rest.")
        if res["history"] and res["history"] != "scanned":
            st.caption(f"Git history: {res['history']}.")
        if hits:
            st.error(f"Found {len(hits)} possible key{'s' if len(hits) != 1 else ''} in `{res['folder']}`.")
            st.dataframe([{"Where": h["where"], "Kind": h["provider"], "Key": h["masked"]} for h in hits],
                         hide_index=True, width="stretch")
            st.markdown("**What to do:** rotate any real key that was committed or shared, then keep it in your "
                        "vault instead (Import a .env file below), and add the file to `.gitignore`. "
                        "If a line is a harmless example, add `keyscout:allow` to it.")
        else:
            st.success(f"No keys found in `{res['folder']}`" + (" or its git history." if res["history"] == "scanned" else "."))

    kx.show_whole_scan(st, ss, ei, lic, update_vault)

    st.divider()
    st.subheader("Import a .env file")
    if not ss.unlocked:
        st.info("Unlock the vault in the sidebar to import keys from a .env file.")
    else:
        st.caption("Adds the keys from a .env file to your vault. The .env file itself is never changed. "
                   "Each key keeps its variable name, so `resolve(\"OPENAI_API_KEY\")` finds it.")
        ss.setdefault("env_upload_n", 0)
        env_path = st.text_input("Path to a .env file", key=f"env_path_{ss.env_upload_n}",
                                 placeholder=str(Path.home() / "code" / "my-project" / ".env"),
                                 help="Mac file pickers hide files that start with a dot, so typing the path is often easier.")
        up = st.file_uploader("…or choose the file", key=f"env_upload_{ss.env_upload_n}")
        include_all = st.checkbox("Also import values whose names don't look like keys", key="env_all")
        env_text = None
        if env_path.strip():
            ep = Path(env_path.strip().strip('"').strip("'")).expanduser()
            if ep.is_file() and ep.stat().st_size <= 1_000_000:
                env_text = ep.read_text(encoding="utf-8", errors="ignore")
            else:
                st.error("That file doesn't exist (or is too big to be a .env file).")
        elif up is not None:
            env_text = up.getvalue().decode("utf-8", "ignore")
        if env_text is not None:
            entries = ei.parse_env(env_text)
            lstate = lic.state()
            limit = lstate["limits"]["keys"]
            rows = ei.plan(entries, ss.vault, limit, include_all)
            if not rows:
                st.warning("No NAME=value lines found in that file.")
            else:
                st.dataframe([{"Name": n, "Service": ei.guess_service(n, v), "Key": vc.mask(v), "Will": act}
                              for n, v, act in rows], hide_index=True, width="stretch")
            todo = [n for n, _, act in rows if act == "add"]
            over = [n for n, _, act in rows if act.startswith("over plan")]
            if over:
                st.warning(f"{len(over)} key{'s' if len(over) != 1 else ''} won't fit: your {lstate['name']} plan "
                           f"holds {limit} keys. Upgrade to Plus for 25, then import again.")
                st.link_button("Upgrade to Plus", lic.PRICING_URL)
            if todo and st.button(f"Import {len(todo)} key{'s' if len(todo) != 1 else ''}", type="primary"):
                added: list[str] = []

                def add_from_env(v: dict) -> None:
                    # Re-plan against the vault as it is on disk right now (another tab may have saved).
                    for n, val, act in ei.plan(entries, v, limit, include_all):
                        if act == "add":
                            e = vc.make_entry(val, ei.guess_service(n, val), "Imported from .env")
                            vendor = km.vendor_from_service({"service": e["service"]})
                            if vendor:
                                e["vendor"] = vendor
                            v[n] = e
                            added.append(n)
                try:
                    update_vault(add_from_env)
                except vc.VaultError as e:
                    st.error(str(e))
                else:
                    ss.env_upload_n += 1  # clears the uploader
                    ss.flash = ("success", f"Imported {len(added)} key{'s' if len(added) != 1 else ''} ✓. Your .env file "
                                           "wasn't changed. Consider deleting it now that the keys are in your vault.")
                    st.rerun()
            elif rows and not todo:
                st.caption("Nothing new to import.")

with tab4:
    from collections import Counter

    cat_all = load_catalog(catalog_mtime())
    checked = [i for i in cat_all if i.get("verified")]
    m = st.columns(3)
    m[0].metric("Services", f"{len(cat_all):,}")
    m[1].metric("Direct key pages", f"{sum(i.get('link_type') == 'key page' for i in cat_all):,}")
    m[2].metric("Countries", len({i['country'] for i in cat_all if i.get('country')}))
    cstate = cu.load_state()
    cdate = cstate.get("updated", "")[:10] or (date.fromtimestamp(CATALOG_PATH.stat().st_mtime).isoformat()
                                                if CATALOG_PATH.exists() else "never")
    st.caption(f"{len(checked):,} services have checked links. List updated {cdate}. New APIs arrive by "
               f"themselves: once a month on Free, every day on Plus. Nothing about you or your keys is sent.")
    t1, t2, t3 = st.columns(3)
    with t1:
        st.markdown("**By country**")
        st.dataframe([{"Country": k, "Services": v} for k, v in
                      Counter(i.get("country", "global") for i in cat_all).most_common(25)],
                     hide_index=True, width="stretch")
    with t2:
        st.markdown("**By category**")
        st.dataframe([{"Category": k, "Services": v} for k, v in
                      Counter(i.get("category", "other") for i in cat_all).most_common(25)],
                     hide_index=True, width="stretch")
    with t3:
        kx.mcp_box(st, cat_all, ss)
    kx.keys_view(st, ss, update_vault)

st.caption("Some sign-up buttons are partner links. KeyScout may earn a commission if you sign up through them, "
           "at no cost to you. Partner links never change which services we show or how we rank them.")

with tab3:
    win = sys.platform == "win32"
    venv_py = APP_DIR / ".venv" / ("Scripts/python.exe" if win else "bin/python")
    # The Windows app runs under pythonw.exe (no console), which can't print; commands need python.exe.
    py = venv_py if venv_py.exists() else Path(sys.executable.replace("pythonw.exe", "python.exe"))
    resolver, monitor = APP_DIR / "resolve_key.py", APP_DIR / "key_monitor.py"
    scanner, importer = APP_DIR / "leak_scan.py", APP_DIR / "env_import.py"
    if win:
        term = (f'& "{py}" "{resolver}" --list\n'
                f'& "{py}" "{resolver}" anthropic-main --env ANTHROPIC_API_KEY -- python my_script.py')
        mon_cmd, env_set, lang = f'& "{py}" "{monitor}"', f'$env:{vc.PASSWORD_ENV} = "..."', "powershell"
    else:
        term = (f'"{py}" "{resolver}" --list\n'
                f'"{py}" "{resolver}" anthropic-main --env ANTHROPIC_API_KEY -- python3 my_script.py')
        mon_cmd, env_set, lang = f'"{py}" "{monitor}"', f'export {vc.PASSWORD_ENV}="..."', "bash"
    st.markdown("**In Python**")
    st.code(f'import sys; sys.path.insert(0, r"{APP_DIR}")\nfrom resolve_key import resolve\n'
            f'api_key = resolve("anthropic-main")', language="python")
    st.caption("Run it with the app's Python (below) or any Python that has `cryptography` and `keyring` installed.")
    st.markdown("**From the terminal** (the raw key is never printed)")
    st.code(term, language=lang)
    st.markdown(f"Command-line tools and the daily check read the master password from {STORE} once you tick "
                f"*Save it in {STORE}* when unlocking, or from the `{vc.PASSWORD_ENV}` environment variable:")
    st.code(env_set, language=lang)
    st.markdown("**Daily key check** runs at 9am with a read-only, no-cost call to each key's own provider, "
                "and warns 14 days before an expiry date you set in My Vault. A key whose provider can't be "
                "told for sure is never sent anywhere; it gets the expiry reminder only. Run it now:")
    st.code(mon_cmd, language=lang)
    proj = r"C:\Users\you\my-project" if win else "~/code/my-project"
    run = f'& "{py}"' if win else f'"{py}"'
    st.markdown("**Leak scan** finds API keys left in a folder (and, with `--git-history`, in every past commit). "
                "`--install-hook` adds a git pre-commit hook that blocks commits containing keys:")
    st.code(f'{run} "{scanner}" "{proj}"\n{run} "{scanner}" "{proj}" --git-history\n'
            f'{run} "{scanner}" "{proj}" --install-hook', language=lang)
    st.markdown("**Import a .env file** into the vault. Without `--apply` it only shows what would be added:")
    env_file = rf"{proj}\.env" if win else f"{proj}/.env"
    st.code(f'{run} "{importer}" "{env_file}"\n{run} "{importer}" "{env_file}" --apply', language=lang)
    if cg.supported():
        st.markdown("**Clipboard:** after you save a key, KeyScout clears it from your clipboard 45 seconds later, "
                    "if it's still there. Anything you copied since is left alone.")

with tab6:
    st.subheader("Compare free plans side by side")
    st.caption("Every free / free-tier API in a category, with free limits and key links, "
               "so you can pick fast without opening each one.")
    cat_all = load_catalog(catalog_mtime())
    cats = sorted({i.get("category", "other") for i in cat_all
                   if i.get("pricing") in ("free", "free-tier")})
    category = st.selectbox("Category", ["all"] + cats, key="compare_category")
    items = [i for i in cat_all if i.get("pricing") in ("free", "free-tier")
             and (category == "all" or i.get("category") == category)]
    items.sort(key=lambda i: i.get("name", "").lower())
    rows = compare_rows(items)
    if rows:
        st.dataframe(rows, hide_index=True, width="stretch")
        st.caption(f"{len(rows)} free / free-tier services" +
                   (f" in {category}" if category != "all" else ""))
    else:
        st.info("No free or free-tier services in this category.")
