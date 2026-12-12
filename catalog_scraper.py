#!/usr/bin/env python3
"""Grow catalog.json from public API directories (read-only, public pages, rate-limited).

Sources (both are the raw Markdown README of a public GitHub repo):
  publicapis  github.com/public-apis/public-apis
  apilists    github.com/public-api-lists/public-api-lists

Usage:
  python3 catalog_scraper.py --source both        merge new entries into catalog.json
  python3 catalog_scraper.py --source both --dry-run
Curated entries are never overwritten. Duplicates (same name or same URL) are skipped.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
CATALOG = HERE / "catalog.json"
UA = "KeyScout/1.0 (open-source API catalog builder)"
SOURCES = {
    "publicapis": "https://raw.githubusercontent.com/public-apis/public-apis/master/README.md",
    "apilists": "https://raw.githubusercontent.com/public-api-lists/public-api-lists/master/README.md",
}
ROW = re.compile(r"^\|\s*\[([^\]]+)\]\(([^)\s]+)\)\s*\|(.*)\|\s*$")
T0 = time.time()


def log(step: str, msg: str) -> None:
    print(f"[{time.time() - T0:5.1f}s] {step:<10} {msg}", flush=True)


def clean(cell: str) -> str:
    return re.sub(r"[`*]", "", cell).strip()


def pricing_from_auth(auth: str) -> str:
    # "No" auth = no key needed, so it's free to call. Anything else: we don't know the price.
    return "free" if auth.lower() in ("no", "") else "unknown"


def parse_readme(md: str, source: str) -> list[dict]:
    """Parse '### Category' headings followed by '| [Name](url) | desc | auth | https | cors |' rows."""
    out, category = [], None
    for line in md.splitlines():
        if line.startswith("### "):
            category = re.sub(r"[^a-z0-9]+", "-", line[4:].strip().lower()).strip("-")
            continue
        m = ROW.match(line.strip())
        if not (m and category):
            continue
        name, url, rest = m.group(1).strip(), m.group(2).strip(), m.group(3)
        cells = [clean(c) for c in rest.split("|")]
        if len(cells) < 2:
            continue
        desc, auth = cells[0], cells[1]
        out.append({
            "name": name,
            "category": category,
            "pricing": pricing_from_auth(auth),
            "auth": auth or "No",
            "description": desc,
            "key_url": url,
            "docs_url": url,
            "source": source,
        })
    return out


def fetch(url: str, retries: int = 3) -> str:
    for attempt in range(1, retries + 1):
        try:
            r = requests.get(url, headers={"User-Agent": UA}, timeout=30)
            if r.status_code == 200:
                return r.text
            log("fetch", f"HTTP {r.status_code} (attempt {attempt}/{retries})")
        except requests.RequestException as e:
            log("fetch", f"{type(e).__name__} (attempt {attempt}/{retries})")
        time.sleep(2 * attempt)
    raise RuntimeError(f"Could not fetch {url}")


def merge(catalog: list[dict], new: list[dict]) -> tuple[list[dict], int]:
    for c in catalog:
        c.setdefault("source", "curated")
    names = {c["name"].lower() for c in catalog}
    urls = {c.get("key_url", "").rstrip("/").lower() for c in catalog}
    added = 0
    for e in new:
        n, u = e["name"].lower(), e["key_url"].rstrip("/").lower()
        if n in names or u in urls:
            continue
        catalog.append(e)
        names.add(n)
        urls.add(u)
        added += 1
    return catalog, added


def write_atomic(path: Path, data: list[dict]) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp_")
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", choices=["publicapis", "apilists", "both"], default="both")
    ap.add_argument("--delay", type=float, default=2.0, help="seconds between requests (default 2)")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    names = list(SOURCES) if a.source == "both" else [a.source]
    catalog = json.loads(CATALOG.read_text()) if CATALOG.exists() else []
    before = len(catalog)
    log("start", f"catalog has {before} entries; sources: {', '.join(names)}")

    for i, src in enumerate(names, 1):
        if i > 1:
            time.sleep(a.delay)
        log(f"step {i}/{len(names)}", f"fetching {src}")
        rows = parse_readme(fetch(SOURCES[src]), src)
        catalog, added = merge(catalog, rows)
        log(f"step {i}/{len(names)}", f"{src}: parsed {len(rows)}, added {added} new")

    if a.dry_run:
        log("done", f"dry run: would grow {before} -> {len(catalog)}")
    else:
        write_atomic(CATALOG, catalog)
        log("done", f"catalog.json {before} -> {len(catalog)} entries (restart not needed; app reloads it)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
