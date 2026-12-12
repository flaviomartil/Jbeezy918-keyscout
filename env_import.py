#!/usr/bin/env python3
"""Import a .env file into the encrypted KeyScout vault.

  python env_import.py path/to/.env            dry run: shows what would be added (masked)
  python env_import.py path/to/.env --apply    adds the keys to the vault
The .env file is never changed or deleted. Master password: same as the CLI tools
(KEYSCOUT_VAULT_PASSWORD, the saved password, or a prompt).
"""
from __future__ import annotations

import argparse
import getpass
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import vault_core as vc  # noqa: E402

try:
    import license_core as lc  # noqa: E402
except Exception:  # licensing is optional for this tool
    lc = None

LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$")
# Prefix -> service, most specific first.
PREFIXES = [("sk-ant-", "Anthropic"), ("sk-proj-", "OpenAI"), ("sk-svcacct-", "OpenAI"), ("ghp_", "GitHub"),
            ("github_pat_", "GitHub"), ("sk_live_", "Stripe"), ("sk_test_", "Stripe"), ("rk_live_", "Stripe"),
            ("rk_test_", "Stripe"), ("AKIA", "AWS"), ("AIza", "Google"), ("xox", "Slack"), ("xai-", "xAI"),
            ("gsk_", "Groq"), ("nvapi-", "NVIDIA"), ("hf_", "Hugging Face"), ("re_", "Resend"), ("SG.", "SendGrid"),
            ("pplx-", "Perplexity"), ("fw_", "Fireworks")]
NAMES = [("ANTHROPIC", "Anthropic"), ("CLAUDE", "Anthropic"), ("OPENAI", "OpenAI"), ("GITHUB", "GitHub"),
         ("STRIPE", "Stripe"), ("AWS", "AWS"), ("GEMINI", "Google Gemini / AI Studio"), ("GOOGLE", "Google"),
         ("SLACK", "Slack"), ("XAI", "xAI"), ("GROK", "xAI"), ("GROQ", "Groq"), ("HUGGING", "Hugging Face"),
         ("HF_", "Hugging Face"), ("RESEND", "Resend"), ("SENDGRID", "SendGrid"), ("TWILIO", "Twilio"),
         ("DEEPSEEK", "DeepSeek"), ("MISTRAL", "Mistral"), ("PERPLEXITY", "Perplexity"),
         ("CLOUDFLARE", "Cloudflare"), ("ELEVENLABS", "ElevenLabs"), ("DEEPGRAM", "Deepgram"), ("NVIDIA", "NVIDIA")]
SECRETISH = re.compile(r"(KEY|SECRET|TOKEN|PASSWORD|PAT|CREDENTIAL)", re.I)


def parse_env(text: str) -> list[tuple[str, str]]:
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = LINE.match(line)
        if not m:
            continue
        name, val = m.group(1), m.group(2).strip()
        if val[:1] in ("'", '"'):
            q = val[0]
            end = val.find(q, 1)
            val = val[1:end] if end > 0 else val[1:]
            if q == '"':
                val = val.replace("\\n", "\n").replace('\\"', '"')
        else:
            val = re.split(r"\s+#", val, maxsplit=1)[0].strip()
        if val:
            out.append((name, val))
    return out


def guess_service(name: str, value: str) -> str:
    for pre, svc in PREFIXES:
        if value.startswith(pre):
            return svc
    up = name.upper()
    for frag, svc in NAMES:
        if frag in up:
            return svc
    return name.replace("_", " ").title()


def looks_secret(name: str, value: str) -> bool:
    return any(value.startswith(p) for p, _ in PREFIXES) or bool(SECRETISH.search(name))


def preview(value: str) -> str:
    """Last 4 characters only, same as the vault."""
    return "****" if len(value) <= 12 else f"****{value[-4:]}"


def key_limit() -> int | None:
    if lc is None:
        return None
    try:
        return int(lc.state()["limits"]["keys"])
    except Exception:
        return None


def plan(entries, vault: dict, limit: int | None, include_all: bool = False):
    """Decide each line: add, duplicate, skip, or over-limit. Pure, so it is easy to test."""
    have_vals = {e.get("key") for e in vault.values() if isinstance(e, dict)}
    size, rows = len(vault), []
    for name, val in entries:
        if not include_all and not looks_secret(name, val):
            rows.append((name, val, "skip (not a key)"))
        elif val in have_vals:
            rows.append((name, val, "duplicate"))
        elif name in vault:
            rows.append((name, val, "duplicate name"))
        elif limit is not None and size >= limit:
            rows.append((name, val, f"over plan limit ({limit} keys)"))
        else:
            rows.append((name, val, "add"))
            have_vals.add(val)
            size += 1
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Import a .env file into the KeyScout vault.")
    ap.add_argument("env_file")
    ap.add_argument("--apply", action="store_true", help="actually write to the vault")
    ap.add_argument("--all", action="store_true", help="also import values whose names don't look like keys")
    ap.add_argument("--category", default="Imported from .env")
    a = ap.parse_args(argv)
    path = Path(a.env_file)
    if not path.is_file():
        print(f"Not found: {path}")
        return 2
    entries = parse_env(path.read_text(encoding="utf-8", errors="ignore"))
    try:
        try:
            pw = vc.master_password()
        except vc.VaultError:
            pw = getpass.getpass("KeyScout master password: ")
        vault = vc.load_vault(pw)
    except vc.VaultError as e:
        print(f"Can't open the vault: {e}")
        return 2
    rows = plan(entries, vault, key_limit(), a.all)
    for name, val, action in rows:
        print(f"  {action:<28} {name:<30} {guess_service(name, val):<20} {preview(val)}")
    todo = [(n, v) for n, v, act in rows if act == "add"]
    if not a.apply:
        print(f"\nDry run: {len(todo)} key(s) would be added. Run again with --apply to add them.")
        return 0
    if todo:
        vault = vc.load_vault(pw)  # re-read right before saving, in case the app changed it
        for name, val in todo:
            if name not in vault:
                vault[name] = vc.make_entry(val, guess_service(name, val), a.category)
        vc.save_vault(pw, vault)
    print(f"\nAdded {len(todo)} key(s). {path} was not changed.")
    if todo:
        print("Tip: your keys are now in the vault. Consider deleting this .env file, and rotate any key "
              "that was ever committed or shared.")
    if any(act.startswith("over plan") for _, _, act in rows):
        print("Some keys were skipped because of the Free plan limit. Upgrade to Plus to add more.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
