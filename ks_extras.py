#!/usr/bin/env python3
"""KeyScout extras. Everything here is local; nothing is uploaded.

- scan_whole(): scan the home folder (Mac, Windows, Linux) for leaked keys and .env files.
- found_plan() / import_found(): bring keys from those .env files into the vault (files never changed).
- check_vault_status(): opt-in "is this key still active?" check, read-only and free, own keys only.
- write_fingerprints() / is_mine(): SHA-256 fingerprints so your own local bot can ask
  "is this key one of mine?" without ever holding the raw key.

CLI (reads the key from stdin and never prints it):
    printf %s "$KEY" | python3 ks_extras.py is-mine [--notify]
    exit 0 = yes, one of yours; 1 = not one of yours; 2 = no fingerprint file yet / no key given.
Fingerprint file: ~/.keyscout/key_fingerprints.json (or $KEYSCOUT_FP_DIR; or <API_COLLECTOR_DIR>/.keyscout
when a custom data folder is set, which keeps tests out of your real home folder).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import key_monitor as km  # noqa: E402
import leak_scan as ls  # noqa: E402
import vault_core as vc  # noqa: E402

WHOLE_MAX_FILES = 200_000
FOUND_CATEGORY = "Found on this computer"
HEAVY_DIRS = {".Trash", ".cache", "node_modules", ".npm", ".cargo", ".rustup", "Applications", "site-packages",
              ".pnpm-store", ".gradle", ".m2", "$RECYCLE.BIN", "System Volume Information"}
HEAVY_PATHS = [("Library", "Caches"), ("Library", "Containers"), ("Library", "Group Containers"),
               ("AppData", "Local", "Temp"), ("AppData", "Local", "Packages")]
ENV_EXAMPLES = (".example", ".sample", ".template")
BUILD_MCP_URL = "https://modelcontextprotocol.io/docs/develop/build-server"


# ---------- whole-computer scan ----------
def is_env_file(name: str) -> bool:
    n = name.lower()
    if n.endswith(ENV_EXAMPLES):
        return False
    return n == ".env" or n.startswith(".env.") or n.endswith(".env")


def _skip_roots() -> set:
    out = set()
    for p in (vc.data_dir(), Path(__file__).resolve().parent):  # the vault folder itself
        try:
            out.add(Path(p).resolve())
        except OSError:
            pass
    return out


def iter_home_files(root: Path, skip: set):
    """Every regular file under root. Never follows symlinks; prunes caches, apps and the vault folder."""
    names = {p.name for p in skip}
    for dp, dns, fns in os.walk(root, topdown=True, followlinks=False):
        d = Path(dp)
        try:
            rel = d.relative_to(root).parts
        except ValueError:
            rel = ()
        keep = []
        for dn in dns:
            parts = rel + (dn,)
            if dn in ls.SKIP_DIRS or dn in HEAVY_DIRS or any(parts[:len(h)] == h for h in HEAVY_PATHS):
                continue
            full = d / dn
            if full.is_symlink():
                continue
            if dn in names:
                try:
                    if full.resolve() in skip:
                        continue
                except OSError:
                    continue
            keep.append(dn)
        dns[:] = sorted(keep)
        for fn in sorted(fns):
            p = d / fn
            if not p.is_symlink():
                yield p


def scan_whole(root=None, max_files: int = WHOLE_MAX_FILES, progress=None) -> dict:
    root = Path(root) if root else Path.home()
    hits, envs, n, capped = [], [], 0, False
    for p in iter_home_files(root, _skip_roots()):
        if n >= max_files:
            capped = True
            break
        n += 1
        if progress and n % 2000 == 0:
            progress(n)
        if is_env_file(p.name):
            envs.append(str(p))
        hits += ls.scan_file(p, p.relative_to(root).as_posix())  # masked results only
    return {"folder": str(root), "hits": hits, "env_files": envs, "scanned": n, "capped": capped}


def mask_mid(value: str) -> str:
    """First 4 + ... + last 4; short values show nothing."""
    value = value or ""
    return "****" if len(value) <= 12 else f"{value[:4]}\u2026{value[-4:]}"


# ---------- bring found keys into the vault ----------
def found_plan(env_files, vault: dict, limit):
    import env_import as ei
    entries, src = [], {}
    for f in env_files:
        try:
            p = Path(f)
            if p.stat().st_size > 1_000_000:
                continue
            for n, v in ei.parse_env(p.read_text(encoding="utf-8", errors="ignore")):
                entries.append((n, v))
                src.setdefault((n, v), f)
        except OSError:
            continue
    return [(n, v, act, src.get((n, v), "")) for n, v, act in ei.plan(entries, vault, limit)]


def import_found(vault: dict, selected, limit=None) -> list:
    """Add (name, value) pairs. Source files are never touched."""
    import env_import as ei
    added = []
    have = {e.get("key") for e in vault.values() if isinstance(e, dict)}
    for n, v in selected:
        if v in have:
            continue
        if limit is not None and len(vault) >= limit:
            break
        name, i = n, 2
        while name in vault:
            name, i = f"{n}_{i}", i + 1
        e = vc.make_entry(v, ei.guess_service(n, v), FOUND_CATEGORY)
        vendor = km.vendor_from_service({"service": e["service"]})
        if vendor:
            e["vendor"] = vendor
        vault[name] = e
        have.add(v)
        added.append(name)
    return added


# ---------- key status (opt-in) ----------
STATUS_WORDS = {"working": "active", "not working": "invalid/revoked"}


def check_entry(entry: dict, timeout: int = 8) -> str:
    # SAFETY: only ever call this on keys from THIS user's own vault, meaning keys they saved
    # themselves or that were found in their own files on their own computer. Never check keys
    # from anywhere else (scraped, pasted by others, found online). The key is never logged.
    key = (entry.get("key") or "").strip()
    if key.startswith(("sk_live_", "rk_live_")):
        return "not checked, live Stripe key"
    vendor, _ = km.route(entry)
    if not vendor:
        return "not checkable"
    status, _ = km.live_check(vendor, key, timeout=timeout)  # read-only, no-cost GET
    return STATUS_WORDS.get(status, "unknown")


def check_vault_status(vault: dict) -> dict:
    """Own vault only (see check_entry). Stores status + checked_at on each entry."""
    now = datetime.now().isoformat(timespec="seconds")
    for e in vault.values():
        if isinstance(e, dict) and e.get("key"):
            e["status"], e["checked_at"] = check_entry(e), now
    return counts(vault)


def counts(vault: dict) -> dict:
    st = [e.get("status") for e in vault.values() if isinstance(e, dict)]
    active, invalid = st.count("active"), st.count("invalid/revoked")
    return {"total": len(vault), "active": active, "invalid": invalid, "unknown": len(vault) - active - invalid}


# ---------- fingerprints (local only) ----------
def fingerprint_path() -> Path:
    if os.environ.get("KEYSCOUT_FP_DIR"):
        return Path(os.environ["KEYSCOUT_FP_DIR"]) / "key_fingerprints.json"
    if os.environ.get("API_COLLECTOR_DIR"):
        return vc.data_dir() / ".keyscout" / "key_fingerprints.json"
    return Path.home() / ".keyscout" / "key_fingerprints.json"


def fingerprint(key: str) -> str:
    return hashlib.sha256(key.strip().encode("utf-8")).hexdigest()


def _key(e) -> str:
    return (e.get("key") if isinstance(e, dict) else e) or ""


def write_fingerprints(vault: dict) -> Path:
    fps = sorted({fingerprint(_key(e)) for e in vault.values() if _key(e)})
    p = fingerprint_path()
    try:
        if json.loads(p.read_text(encoding="utf-8")).get("fingerprints") == fps:
            return p
    except (OSError, ValueError):
        pass
    p.parent.mkdir(parents=True, exist_ok=True)
    data = {"note": "SHA-256 fingerprints of your own KeyScout keys, never the keys. Local only.",
            "count": len(fps), "updated_at": datetime.now().isoformat(timespec="seconds"), "fingerprints": fps}
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".fp_")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    return p


def is_mine(key: str, path=None) -> bool:
    """True if this key's fingerprint is in your fingerprint file."""
    try:
        data = json.loads(Path(path or fingerprint_path()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return fingerprint(key) in set(data.get("fingerprints", []))


# ---------- UI pieces (called from keyvault_app.py) ----------
def run_whole_scan(st, ss) -> None:
    note = st.empty()
    with st.spinner("Scanning your whole computer. This can take a few minutes\u2026"):
        res = scan_whole(Path.home(), progress=lambda n: note.caption(f"Checked {n:,} files\u2026"))
    note.empty()
    ss.whole_result, ss.scan_result = res, None


def show_whole_scan(st, ss, ei, lic, update_vault) -> None:
    res = ss.get("whole_result")
    if not res:
        return
    import pandas as pd
    if res["capped"]:
        st.warning(f"Stopped after {WHOLE_MAX_FILES:,} files, so some folders weren't checked.")
    st.caption(f"Checked {res['scanned']:,} files in `{res['folder']}`. Caches, apps, the Trash and "
               "KeyScout's own vault folder are skipped.")
    hits = res["hits"]
    if hits:
        st.error(f"Found {len(hits)} possible key{'s' if len(hits) != 1 else ''} on this computer.")
        st.dataframe([{"Where": h["where"], "Kind": h["provider"], "Key": h["masked"]} for h in hits],
                     hide_index=True, width="stretch")
    else:
        st.success("No leaked keys found on this computer.")
    envs = res["env_files"]
    if not envs:
        st.caption("No .env files found.")
        return
    st.markdown(f"**.env files found: {len(envs)}**")
    st.dataframe([{"File": f} for f in envs], hide_index=True, width="stretch")
    st.markdown("#### Bring these into the vault")
    if not ss.get("unlocked"):
        st.info("Unlock the vault in the sidebar to bring these keys into your vault.")
        return
    lstate = lic.state()
    limit = lstate["limits"]["keys"]
    rows = found_plan(envs, ss.vault, limit)
    if not rows:
        st.caption("No NAME=value lines found in those files.")
        return
    df = pd.DataFrame([{"Import": act == "add", "Name": n, "Service": ei.guess_service(n, v), "Key": mask_mid(v),
                        "Will": act, "File": src} for n, v, act, src in rows])
    edited = st.data_editor(df, key="found_editor", hide_index=True, width="stretch",
                            disabled=["Name", "Service", "Key", "Will", "File"])
    recs = edited.to_dict("records") if hasattr(edited, "to_dict") else list(edited)
    pick = [(rows[i][0], rows[i][1]) for i, r in enumerate(recs) if i < len(rows) and r.get("Import")]
    st.caption("Only new keys are ticked to start. Untick anything you don't want. Your files are never changed.")
    if any(r[2].startswith("over plan") for r in rows):
        st.warning(f"Some keys won't fit: your {lstate['name']} plan holds {limit} keys.")
    if pick and st.button(f"Bring {len(pick)} key{'s' if len(pick) != 1 else ''} into the vault",
                          type="primary", key="found_import"):
        added: list = []
        try:
            update_vault(lambda v: added.extend(import_found(v, pick, limit)))
        except vc.VaultError as e:
            st.error(str(e))
            return
        ss.flash = ("success", f"Added {len(added)} key{'s' if len(added) != 1 else ''} found on this computer \u2713. "
                               "Your files weren't changed. Tip: rotate any key that was ever committed, shared "
                               "or left somewhere public.")
        ss.whole_result = None
        st.rerun()


_MCP_RX = re.compile(r"(?i)\bmcp\b|modelcontextprotocol")
_STOP = {"api", "mcp", "the", "and", "server", "key", "keys"}


def _words(s: str) -> set:
    return set(re.findall(r"[a-z0-9]{3,}", (s or "").lower())) - _STOP


def mcp_items(catalog, vault: dict):
    """MCP servers listed in the directory (no invented ones), and those matching the user's services."""
    allm = [i for i in catalog if _MCP_RX.search(" ".join(str(i.get(k, "")) for k in ("name", "key_url", "docs_url")))]
    words = set().union(*[_words(e.get("service", "")) for e in vault.values() if isinstance(e, dict)] or [set()])
    mine = [i for i in allm if words & _words(i.get("name", ""))]
    return mine, allm


def mcp_box(st, catalog, ss) -> None:
    st.markdown("**MCP servers**")
    mine, allm = mcp_items(catalog, ss.vault if ss.get("unlocked") else {})
    rows = mine or allm[:25]
    if rows:
        st.dataframe([{"MCP server": i["name"], "Link": i.get("docs_url") or i.get("key_url") or ""} for i in rows],
                     hide_index=True, width="stretch")
        st.caption(f"{len(mine)} match your keys." if mine else f"{len(allm)} MCP servers in the directory.")
    else:
        st.caption("No MCP servers in the directory yet.")
    st.link_button("Custom MCP (build your own)", BUILD_MCP_URL)


def keys_view(st, ss, update_vault) -> None:
    st.divider()
    st.markdown("### \U0001F511 Keys")
    if not ss.get("unlocked"):
        st.info("Unlock the vault in the sidebar to see your keys, their status and the Keys collected counter.")
        return
    v = ss.vault
    c = counts(v)
    m = st.columns(4)
    m[0].metric("Keys collected", c["total"])
    m[1].metric("Active", c["active"])
    m[2].metric("Invalid", c["invalid"])
    m[3].metric("Unknown", c["unknown"])
    rows = []
    for n, e in sorted(v.items()):
        e = e if isinstance(e, dict) else {"key": e}
        rows.append({"Name": f"{e.get('service') or '-'} / {n}", "Key": mask_mid(_key(e)),
                     "Source": e.get("category") or "added by hand", "Tracked since": (e.get("added") or "\u2014")[:10],
                     "Status": e.get("status") or "not checked", "Checked": (e.get("checked_at") or "\u2014")[:16]})
    if rows:
        st.dataframe(rows, hide_index=True, width="stretch")
    else:
        st.caption("No keys yet.")
    st.caption("Token usage: KeyScout doesn't count tokens yet, so there's no usage number to show.")
    if v and st.button("Check if still active", key="ks_check_active"):
        with st.spinner("Asking each provider (read-only, no cost)\u2026"):
            try:
                update_vault(check_vault_status)
            except vc.VaultError as e:
                st.error(str(e))
                return
        st.rerun()
    st.caption("Checks only your own keys, with a read-only, no-cost call to each provider. Live Stripe keys are skipped.")
    try:
        write_fingerprints(v)
    except OSError:
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Is this key one of mine? (fingerprint check, local only)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("is-mine", help="read a key on stdin; exit 0 if it is one of yours")
    m.add_argument("--notify", action="store_true", help="also pop up a desktop alert when it is yours")
    a = ap.parse_args(argv)
    if not fingerprint_path().exists():
        print("No fingerprint file yet. Open KeyScout and unlock the vault once.")
        return 2
    key = sys.stdin.readline().strip()
    if not key:
        print("Pipe the key in on stdin.")
        return 2
    if is_mine(key):
        print(f"Yes: this key is one of yours (fingerprint {fingerprint(key)[:12]}...). Rotate it if it turned up "
              "somewhere it shouldn't be.")
        if a.notify:
            km.notify(["One of your keys turned up somewhere. Open KeyScout and rotate it."],
                      title="KeyScout: your key was found")
        return 0
    print("No: this key isn't one of yours.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
