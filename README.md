# KeyScout

**Find a free API, grab its key, and keep the key safe, all on your own computer.**

KeyScout is a free, open-source desktop tool with three jobs:

1. **Discover.** Search 15,000+ public APIs and services, sorted into free, free-tier and paid, with a direct link to each key page. The list updates itself daily from a signed feed, and dead links are found and fixed automatically.
2. **Vault.** Save your API keys in an encrypted vault on your own machine (Fernet + PBKDF2, file mode 600). Your code asks for a key by *name*, so the raw key never lives in your scripts or `.env` files.
3. **Guard.** Scan folders for leaked keys, import an existing `.env` into the vault, clear copied keys off the clipboard, and run a daily read-only check that each saved key still works.

Nothing is uploaded. The app binds to `127.0.0.1` only.

Built by **Joe Budds / SavvyTech** (first version October 2026).

## Quick start

```bash
git clone https://github.com/Jbeezy918/keyscout.git
cd keyscout
python3 -m pip install -r requirements.txt
python3 launcher.py                            # opens http://127.0.0.1:8531
```

`launcher.py` works the same as `python3 -m streamlit run keyvault_app.py`, but also opens
the browser for you. On first run you create a master password. It can't be recovered, so
write it down.

## Desktop app (macOS / Windows)

The one-click builds are made with PyInstaller: double-click `KeyScout.app` on a Mac or
`KeyScout.exe` on Windows, and KeyScout opens in your browser. No terminal or Python
install is needed for the person using it.

Build the installer for the computer you are on (PyInstaller cannot cross-compile):

```bash
python3 build.py
```

Output is `dist/KeyScout.app` on macOS, `dist/KeyScout.exe` on Windows, or a single
`dist/KeyScout` binary on Linux. The packaged app keeps the encrypted vault in the normal
per-user data folder (`~/Library/Application Support/KeyScout` on macOS,
`%APPDATA%\KeyScout` on Windows), so updates never overwrite it. Release builds are also
produced by `.github/workflows/desktop-build.yml`.

## Use a saved key from code

```bash
python3 resolve_key.py --list
python3 resolve_key.py openai-main --env OPENAI_API_KEY -- python3 my_script.py
```

```python
from resolve_key import resolve
key = resolve("openai-main")
```

## Files

| File | What it does |
|---|---|
| `keyvault_app.py` | The app: Discover, My Vault, Scan & Import, How to use |
| `vault_core.py` | Encrypted vault, atomic writes, optional OS keychain |
| `resolve_key.py` | Get a key by name in Python or the shell; never prints it |
| `catalog_update.py` | Pulls the signed daily API list and verifies its signature |
| `catalog_scraper.py` | Rebuilds `catalog.json` from public-apis and public-api-lists |
| `link_check.py`, `link_fixes.py` | Find and repair dead key-page links |
| `key_monitor.py` | Read-only, no-cost "is this key still working?" checks |
| `leak_scan.py` | Finds API keys sitting in files |
| `env_import.py` | Moves a `.env` file into the vault |
| `clipboard_washer.py`, `clipboard_guard.py` | Clear copied keys off the clipboard |
| `pricing_relabel.py` | Optional: relabels pricing with a local Ollama model |

## Tests

```bash
python3 -m pytest -q tests
```

## Help make it better

See [CONTRIBUTING.md](CONTRIBUTING.md). Ideas we'd like help with are in the Issues tab, marked **good first issue**.

## Credits

The API list starts from [public-apis](https://github.com/public-apis/public-apis) and public-api-lists (both MIT) and the MCP registry, then gets checked, labeled and kept current by KeyScout.

## License

MIT. See [LICENSE](LICENSE).
