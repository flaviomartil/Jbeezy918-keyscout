#!/usr/bin/env python3
"""KeyScout key monitor: is each vault key still working, and is it about to expire?

    python3 key_monitor.py            check every key, write monitor_status.json, notify on problems
    python3 key_monitor.py --quiet    same, no macOS notification (used by tests)

Live checks hit a READ-ONLY, no-cost endpoint per vendor (list models, whoami, account).
They never send a message, run a model or charge anything. Keys are never printed or logged;
monitor_status.json holds only names, statuses and dates.
Expiry comes from the date you set on a key in the app (My Vault).
Master password: KEYSCOUT_VAULT_PASSWORD or the password saved for the daily check
(macOS Keychain / Windows Credential Manager).

Which vendor a key is checked against: the entry's saved vendor, else the EXACT service
name, else a vendor-specific key prefix. A key whose prefix belongs to a different vendor is
never sent anywhere, and anything unrecognised gets an expiry-only check.
"""
from __future__ import annotations

import argparse, json, os, re, subprocess, sys, tempfile, warnings
from datetime import date, datetime
from pathlib import Path

warnings.filterwarnings("ignore", message="urllib3 v2 only supports OpenSSL")  # macOS system Python 3.9
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_core as vc  # noqa: E402

WARN_DAYS = 14

# vendor id -> (url, header builder). All GET, read-only, free.
CHECKS = {
    "openai":      ("https://api.openai.com/v1/models", lambda k: {"Authorization": f"Bearer {k}"}),
    "anthropic":   ("https://api.anthropic.com/v1/models", lambda k: {"x-api-key": k, "anthropic-version": "2023-06-01"}),
    "groq":        ("https://api.groq.com/openai/v1/models", lambda k: {"Authorization": f"Bearer {k}"}),
    "mistral":     ("https://api.mistral.ai/v1/models", lambda k: {"Authorization": f"Bearer {k}"}),
    "gemini":      ("https://generativelanguage.googleapis.com/v1beta/models", lambda k: {"x-goog-api-key": k}),
    "openrouter":  ("https://openrouter.ai/api/v1/key", lambda k: {"Authorization": f"Bearer {k}"}),
    "together":    ("https://api.together.xyz/v1/models", lambda k: {"Authorization": f"Bearer {k}"}),
    "cohere":      ("https://api.cohere.com/v1/models", lambda k: {"Authorization": f"Bearer {k}"}),
    "elevenlabs":  ("https://api.elevenlabs.io/v1/user", lambda k: {"xi-api-key": k}),
    "deepgram":    ("https://api.deepgram.com/v1/projects", lambda k: {"Authorization": f"Token {k}"}),
    "replicate":   ("https://api.replicate.com/v1/account", lambda k: {"Authorization": f"Bearer {k}"}),
    "huggingface": ("https://huggingface.co/api/whoami-v2", lambda k: {"Authorization": f"Bearer {k}"}),
    "github":      ("https://api.github.com/user", lambda k: {"Authorization": f"Bearer {k}"}),
    "stripe":      ("https://api.stripe.com/v1/balance", lambda k: {"Authorization": f"Bearer {k}"}),
    "sendgrid":    ("https://api.sendgrid.com/v3/scopes", lambda k: {"Authorization": f"Bearer {k}"}),
    "resend":      ("https://api.resend.com/domains", lambda k: {"Authorization": f"Bearer {k}"}),
    "telegram":    ("https://api.telegram.org/bot{key}/getMe", lambda k: {}),
    "xai":         ("https://api.x.ai/v1/models", lambda k: {"Authorization": f"Bearer {k}"}),
    "nvidia":      ("https://integrate.api.nvidia.com/v1/models", lambda k: {"Authorization": f"Bearer {k}"}),
    "cerebras":    ("https://api.cerebras.ai/v1/models", lambda k: {"Authorization": f"Bearer {k}"}),
    "fireworks":   ("https://api.fireworks.ai/inference/v1/models", lambda k: {"Authorization": f"Bearer {k}"}),
    "gitlab":      ("https://gitlab.com/api/v4/user", lambda k: {"Authorization": f"Bearer {k}"}),
    "digitalocean": ("https://api.digitalocean.com/v2/account", lambda k: {"Authorization": f"Bearer {k}"}),
    "vercel":      ("https://api.vercel.com/v2/user", lambda k: {"Authorization": f"Bearer {k}"}),
    "netlify":     ("https://api.netlify.com/api/v1/user", lambda k: {"Authorization": f"Bearer {k}"}),
    "notion":      ("https://api.notion.com/v1/users/me",
                    lambda k: {"Authorization": f"Bearer {k}", "Notion-Version": "2022-06-28"}),
    "airtable":    ("https://api.airtable.com/v0/meta/whoami", lambda k: {"Authorization": f"Bearer {k}"}),
    "npm":         ("https://registry.npmjs.org/-/whoami", lambda k: {"Authorization": f"Bearer {k}"}),
    "supabase":    ("https://api.supabase.com/v1/projects", lambda k: {"Authorization": f"Bearer {k}"}),
}


def status_path() -> Path:
    return vc.data_dir() / "monitor_status.json"


# Exact catalog/service names (lowercase) -> vendor. Exact only: "Azure OpenAI" is not OpenAI.
SERVICE_VENDOR = {
    "openai": "openai", "anthropic": "anthropic", "anthropic claude": "anthropic", "claude": "anthropic",
    "groq": "groq", "mistral": "mistral", "mistral ai": "mistral",
    "gemini": "gemini", "google gemini": "gemini", "google gemini / ai studio": "gemini", "google ai studio": "gemini",
    "openrouter": "openrouter", "together": "together", "together ai": "together", "cohere": "cohere",
    "elevenlabs": "elevenlabs", "deepgram": "deepgram", "replicate": "replicate",
    "hugging face": "huggingface", "huggingface": "huggingface", "github": "github", "github api": "github",
    "stripe": "stripe", "sendgrid": "sendgrid", "resend": "resend",
    "telegram bot": "telegram", "telegram bot api": "telegram",
    "xai": "xai", "grok": "xai", "nvidia": "nvidia", "nvidia nim": "nvidia",
    "cerebras": "cerebras", "fireworks": "fireworks", "fireworks ai": "fireworks",
    "gitlab": "gitlab", "digitalocean": "digitalocean", "digital ocean": "digitalocean",
    "vercel": "vercel", "netlify": "netlify", "notion": "notion", "airtable": "airtable",
    "npm": "npm", "supabase": "supabase",
}

# Vendor-specific key formats, most specific first. A bare "sk-" is NOT here: OpenAI,
# DeepSeek and others all use it, so it proves nothing about who issued the key.
PREFIXES = [
    ("sk-ant-", "anthropic"), ("sk-or-", "openrouter"),
    ("sk-proj-", "openai"), ("sk-svcacct-", "openai"), ("sk-admin-", "openai"),
    ("gsk_", "groq"), ("hf_", "huggingface"), ("r8_", "replicate"),
    ("github_pat_", "github"), ("ghp_", "github"), ("gho_", "github"), ("ghu_", "github"),
    ("ghs_", "github"), ("ghr_", "github"),
    ("sk_live_", "stripe"), ("sk_test_", "stripe"), ("rk_live_", "stripe"), ("rk_test_", "stripe"),
    ("pk_live_", "stripe publishable"), ("pk_test_", "stripe publishable"),
    ("SG.", "sendgrid"), ("re_", "resend"), ("AIza", "google"),
    ("xoxb-", "slack"), ("xoxp-", "slack"), ("AKIA", "aws"), ("ASIA", "aws"), ("nvapi-", "nvidia"), ("xai-", "xai"),
    ("csk-", "cerebras"), ("glpat-", "gitlab"), ("dop_v1_", "digitalocean"),
    ("ntn_", "notion"), ("npm_", "npm"), ("sbp_", "supabase"),
]
# Prefix families that are compatible with a more specific vendor: every Gemini key is a
# Google "AIza" key, but a Google Maps key is not a Gemini key.
COMPATIBLE = {("gemini", "google")}
_TELEGRAM = re.compile(r"^\d{6,12}:[A-Za-z0-9_-]{30,}$")


def vendor_from_key(key: str) -> str | None:
    """Who issued this key, judged only by an unambiguous prefix. None if it can't be told."""
    key = key.strip()
    for prefix, vendor in PREFIXES:
        if key.startswith(prefix):
            return vendor
    return "telegram" if _TELEGRAM.match(key) else None


def vendor_from_service(entry: dict) -> str | None:
    saved = (entry.get("vendor") or "").lower()
    if saved in CHECKS:
        return saved
    return SERVICE_VENDOR.get((entry.get("service") or "").strip().lower())


def route(entry: dict) -> tuple[str | None, str]:
    """(vendor to check against, reason). vendor None means: don't send the key anywhere."""
    by_service = vendor_from_service(entry)
    by_key = vendor_from_key(entry.get("key", ""))
    if by_service and by_key and by_key != by_service and (by_service, by_key) not in COMPATIBLE:
        return None, f"key looks like a {by_key} key, not {by_service}; not sent. Expiry only"
    vendor = by_service or by_key
    if vendor not in CHECKS:
        return None, "this vendor has no free check; expiry only"
    return vendor, ""


def vendor_for(name: str, entry: dict) -> str | None:
    """Kept for callers of the old API. The vault name is ignored on purpose."""
    return route(entry)[0]


def live_check(vendor: str, key: str, timeout: int = 12) -> tuple[str, str]:
    url, hdr = CHECKS[vendor]
    try:
        r = requests.get(url.replace("{key}", key), headers=hdr(key), timeout=timeout)
    except requests.RequestException as e:
        return "unreachable", type(e).__name__
    if r.status_code in (200, 201, 204):
        return "working", "accepted"
    if r.status_code == 429:
        return "working", "accepted (rate-limited right now)"
    if r.status_code in (401, 403):
        return "not working", f"rejected ({r.status_code}): revoked, expired or wrong key"
    return "unknown", f"HTTP {r.status_code}"


def expiry_state(expires: str | None, today: date | None = None) -> tuple[str, int | None]:
    if not expires:
        return "", None
    try:
        days = (date.fromisoformat(expires) - (today or date.today())).days
    except ValueError:
        return "bad date", None
    if days < 0:
        return "expired", days
    if days <= WARN_DAYS:
        return "expiring soon", days
    return "ok", days


def check_vault(vault: dict) -> dict:
    out = {}
    for name, e in sorted(vault.items()):
        e = e if isinstance(e, dict) else {"key": e}
        vendor, why = route(e)
        status, detail = live_check(vendor, e["key"]) if vendor else ("no live check", why)
        exp, days = expiry_state(e.get("expires"))
        if exp == "expired" and status != "not working":
            status = "expired"
        out[name] = {"service": e.get("service", ""), "status": status, "detail": detail, "vendor": vendor,
                     "expires": e.get("expires") or "", "expiry": exp, "days_left": days,
                     "checked": datetime.now().isoformat(timespec="seconds")}
    return out


def problems(results: dict) -> list[str]:
    return [f"{n}: {r['status'] if r['status'] in ('not working', 'expired') else r['expiry']}"
            for n, r in results.items()
            if r["status"] in ("not working", "expired") or r["expiry"] == "expiring soon"]


def write_status(results: dict) -> None:
    p = status_path()
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".mon_")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


TITLE = "KeyScout: key needs attention"

# Windows toast via PowerShell's own app id (no extra install). The text arrives in an
# environment variable, never inside the script, so a key name can't break out of it.
_WIN_TOAST = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$n = $t.GetElementsByTagName('text')
$n.Item(0).AppendChild($t.CreateTextNode($env:KS_TITLE)) > $null
$n.Item(1).AppendChild($t.CreateTextNode($env:KS_MSG)) > $null
$id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($t))
"""


# The message travels as an argv item, never inside the AppleScript source.
_MAC_NOTIFY = ["-e", "on run argv", "-e", "display notification (item 1 of argv) with title (item 2 of argv)",
               "-e", "end run"]


def notify(lines: list[str], title: str = TITLE) -> None:
    msg = "; ".join(lines)[:220]
    try:
        if sys.platform == "win32":
            subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                            "-Command", _WIN_TOAST],
                           env={**os.environ, "KS_TITLE": title, "KS_MSG": msg},
                           capture_output=True, timeout=20,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        elif sys.platform == "darwin":
            subprocess.run(["osascript", *_MAC_NOTIFY, msg, title], capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass  # a missed popup must never stop the check; the result is still in the status file


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)
    # Same daily job keeps the API list fresh (it doesn't need the vault). Never fails the check.
    try:
        import catalog_update as cu
        r = cu.update()
        if r["status"] == "updated":
            print(f"API list updated: {r['count']} services ({r['new']} new).")
        news = cu.announcement()
        if news and not a.quiet:
            notify([news], title="KeyScout: new APIs")
    except Exception:
        pass
    if not vc.vault_exists():
        print("No vault yet; nothing to monitor.")
        return 0
    try:
        vault = vc.load_vault(vc.master_password())
    except vc.VaultError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    results = check_vault(vault)
    write_status(results)
    bad = problems(results)
    for n, r in results.items():
        print(f"{n:28} {r['status']:14} {r['expiry'] or '-':14} {r['detail']}")
    if bad and not a.quiet:
        notify(bad)
    print(f"{len(results)} keys checked, {len(bad)} need attention.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
