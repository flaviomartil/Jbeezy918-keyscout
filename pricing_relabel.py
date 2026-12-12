#!/usr/bin/env python3
"""Relabel catalog pricing with a stronger local model, from each service's pricing page.

Writes pricing_overlay.json (lowercase name -> labels). The app applies the overlay on top of
catalog.json at load time, so the NUC refreshing catalog.json never wipes these labels.

    python3 pricing_relabel.py              unknown first, then paid, then free-tier (resumable)
    python3 pricing_relabel.py --limit 20   do 20 and stop
    python3 pricing_relabel.py --status     how far along

Pricing levels (shared with the app):
  free       free to use, no paid plans
  free-tier  an ongoing free plan or monthly free quota PLUS paid plans
  paid       no ongoing free plan (a one-time trial or sign-up credit counts as paid)
Cost: $0, local Ollama only. Shares the code crew's GPU lock (~/Crew/.ollama.lock).
"""
from __future__ import annotations

import argparse, fcntl, html, json, os, re, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

import requests

HERE = Path(__file__).resolve().parent
CATALOG = HERE / "catalog.json"
OVERLAY = HERE / "pricing_overlay.json"
LOCK = Path.home() / "Crew" / ".ollama.lock"
OLLAMA = os.environ.get("RELABEL_OLLAMA", "http://localhost:11434")
MODEL = os.environ.get("RELABEL_MODEL", "qwen2.5:14b")
UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/126 Safari/537.36"}

SCHEMA = {"type": "object", "properties": {
    "pricing": {"type": "string", "enum": ["free", "free-tier", "paid", "unknown"]},
    "free_limit": {"type": "string"}, "starting_price": {"type": "string"}, "best_for": {"type": "string"},
    "basis": {"type": "string", "enum": ["page", "knowledge", "none"]}},
    "required": ["pricing", "free_limit", "starting_price", "best_for", "basis"]}

PROMPT = """You label developer APIs for a comparison directory.
Service: {name}
Category: {category}
What it does: {desc}
Text from its pricing/home page (may be empty or partial):
---
{text}
---
Return JSON:
- pricing: "free" = free to use with no paid plans. "free-tier" = an ONGOING free plan or monthly free quota that does not expire, plus paid plans. "paid" = no ongoing free plan; a one-time trial or sign-up credit still counts as "paid". "unknown" = you cannot tell.
- free_limit: what the free option includes, under 12 words, or "" if none.
- starting_price: cheapest paid plan, e.g. "$20/mo" or "$0.0079 per SMS", or "" if unknown.
- best_for: who or what it is best for, under 12 words.
- basis: "page" if the page text supports your answer, "knowledge" if you relied on what you already know about this well-known service, "none" if unknown.
Only use "knowledge" for widely known services you are sure about. Never guess prices."""


def load(p: Path, default):
    try:
        return json.loads(p.read_text())
    except Exception:
        return default


def save_overlay(data: dict) -> None:
    fd, tmp = tempfile.mkstemp(dir=HERE, prefix=".overlay_")
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=1, sort_keys=True)
    os.replace(tmp, OVERLAY)


def page_text(item: dict) -> str:
    urls = []
    if item.get("pricing_url"):
        urls.append(item["pricing_url"])
    for k in ("docs_url", "key_url", "signup_url"):
        if item.get(k):
            u = urlparse(item[k]); urls.append(f"{u.scheme}://{u.netloc}/pricing"); break
    for u in urls:
        try:
            r = requests.get(u, headers=UA, timeout=12, allow_redirects=True)
            if r.status_code >= 400:
                continue
            raw = r.content.decode(r.encoding if r.encoding and r.encoding.lower() != "iso-8859-1" else "utf-8", "ignore")
            t = re.sub(r"(?is)<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", raw)
            t = html.unescape(re.sub(r"<[^>]+>", " ", t))
            t = re.sub(r"\s+", " ", t).strip()
            if len(t) < 200:
                continue
            # keep the text around prices; nav menus come first on most pages
            snips, last = [], -1
            for m in re.finditer(r"(?i)\$\s?\d|free (plan|tier|trial)|per month|/mo\b|credits?\b", t):
                if m.start() > last:
                    a, b = max(0, m.start() - 200), m.start() + 250
                    snips.append(t[a:b]); last = b
                if sum(map(len, snips)) > 3500:
                    break
            return " … ".join(snips) if snips else t[:2500]
        except Exception:
            continue
    return ""


def label(item: dict, text: str) -> dict:
    body = {"model": MODEL, "stream": False, "format": SCHEMA,
            "options": {"temperature": 0, "num_ctx": 8192},
            "messages": [{"role": "user", "content": PROMPT.format(
                name=item["name"], category=item.get("category", ""),
                desc=(item.get("description") or "")[:300], text=text or "(empty)")}]}
    with open(LOCK, "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)  # wait our turn on the GPU
        r = requests.post(f"{OLLAMA}/api/chat", json=body, timeout=600)
    r.raise_for_status()
    out = json.loads(r.json()["message"]["content"])
    out = {k: (str(out.get(k, "")).strip()[:120]) for k in SCHEMA["properties"]}
    if out["pricing"] not in ("free", "free-tier", "paid", "unknown"):
        out["pricing"] = "unknown"
    out["checked"] = date.today().isoformat()
    out["model"] = MODEL
    return out


def queue(catalog: list[dict], overlay: dict) -> list[dict]:
    order = {"unknown": 0, "paid": 1, "free-tier": 2}
    todo = [i for i in catalog if i.get("pricing", "unknown") in order and i["name"].lower() not in overlay]
    return sorted(todo, key=lambda i: (order[i.get("pricing", "unknown")], i["name"].lower()))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--until-hour", type=int, default=None, help="stop cleanly at this local hour (e.g. 7)")
    ap.add_argument("--names", nargs="*", help="relabel just these services (test / fix one)")
    a = ap.parse_args()
    catalog, overlay = load(CATALOG, []), load(OVERLAY, {})
    todo = queue(catalog, overlay)
    if a.status:
        from collections import Counter
        print(f"done {len(overlay)}  left {len(todo)}  labels {dict(Counter(v['pricing'] for v in overlay.values()))}")
        return 0
    if a.names:
        want = {n.lower() for n in a.names}
        todo = [i for i in catalog if i["name"].lower() in want]
    if a.limit:
        todo = todo[: a.limit]
    t0, n = time.time(), len(todo)
    with ThreadPoolExecutor(6) as pool:  # fetch pages ahead while the model works
        pages = pool.map(page_text, todo)
        for i, (item, text) in enumerate(zip(todo, pages), 1):
            if a.until_hour is not None and time.localtime().tm_hour == a.until_hour:
                print(f"stopping at {a.until_hour}:00 as scheduled; resumes next night", flush=True)
                pool.shutdown(wait=False, cancel_futures=True)
                break
            try:
                overlay[item["name"].lower()] = label(item, text)
            except Exception as e:
                print(f"  skip {item['name']}: {e}", flush=True)
                continue
            if i % 5 == 0 or i == n:
                save_overlay(overlay)
            el = time.time() - t0
            v = overlay[item["name"].lower()]
            print(f"[{el/60:5.1f} min] {i}/{n} ~{el/i*(n-i)/60:.0f} min left  {item['name']}: "
                  f"{item.get('pricing','unknown')} -> {v['pricing']} ({v['basis']}) {v['starting_price']}", flush=True)
    save_overlay(overlay)
    if a.until_hour is not None:  # night run: give the GPU memory back for the day
        try:
            requests.post(f"{OLLAMA}/api/generate", json={"model": MODEL, "keep_alive": 0}, timeout=30)
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
