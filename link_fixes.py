"""Turn link_report.json into dead_links.json (URLs that are really gone) and apply them to catalog rows.

  python3 link_fixes.py            refresh dead_links.json from link_report.json
  python3 link_fixes.py --apply    also rewrite catalog.json with the fixes (read-only otherwise)

Rules (applied by catalog_update.clean_items, so they stick through every daily publish):
  dead key_url    -> sign-up page if it is alive, else docs page if alive, else the site's front page
  dead docs_url / signup_url / pricing_url -> field dropped
  row whose every link is dead -> dropped
Timeouts, 5xx and 402 are treated as flaky, not dead.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPORT = HERE / "link_report.json"
DEAD = HERE / "dead_links.json"
LINKS = ("key_url", "signup_url", "pricing_url", "docs_url")


def really_dead(status: str) -> bool:
    if status.startswith("ERR"):
        return "Timeout" not in status
    return status.isdigit() and int(status) in (404, 410, 400, 451)


def build(report_path: Path = REPORT, out: Path = DEAD) -> list[str]:
    rep = json.loads(report_path.read_text(encoding="utf-8"))
    urls = sorted(u for u, v in rep["dead_links"].items() if really_dead(v["status"]))
    out.write_text(json.dumps(urls, indent=0), encoding="utf-8")
    return urls


def load_dead(path: Path = DEAD) -> set[str]:
    try:
        return set(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return set()


def _front(url: str) -> str:
    from urllib.parse import urlsplit
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}/" if p.netloc else ""


def fix_row(row: dict, dead: set[str]) -> dict | None:
    """Return the fixed row, or None if nothing in it is alive."""
    if not any(row.get(f) in dead for f in LINKS):
        return row
    row = dict(row)
    key = row.get("key_url")
    for f in ("docs_url", "signup_url", "pricing_url"):
        if row.get(f) in dead:
            del row[f]
    if key in dead:
        alt = next((row[f] for f in ("signup_url", "docs_url") if row.get(f)), None)
        if alt:
            row["key_url"], row["link_type"] = alt, "sign-up" if alt == row.get("signup_url") else "homepage"
        else:
            front = _front(key)
            if not front or front in dead:
                return None
            row["key_url"], row["link_type"] = front, "homepage"
    return row


def apply(items: list[dict], dead: set[str]) -> list[dict]:
    if not dead:
        return items
    return [r for r in (fix_row(i, dead) for i in items) if r is not None]


if __name__ == "__main__":
    n = len(build())
    print(f"{n} dead URLs written to {DEAD}")
    if "--apply" in sys.argv:
        cat = HERE / "catalog.json"
        items = json.loads(cat.read_text(encoding="utf-8"))
        fixed = apply(items, load_dead())
        cat.write_text(json.dumps(fixed, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        print(f"catalog.json: {len(items)} -> {len(fixed)} rows")
