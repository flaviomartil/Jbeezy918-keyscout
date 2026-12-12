# KeyScout browser extension

This unpacked extension offers to save a key you just created on a provider's page into
your local KeyScout vault. It only ever sends the key to `http://127.0.0.1:8532`, where
`browser_bridge.py` is listening. Nothing goes to the internet.

## Install (Chrome, Edge, Brave, or another Chromium browser)

1. Run the local receiver from the KeyScout folder:

       python3 browser_bridge.py

2. Print the pairing token:

       python3 browser_bridge.py --show-token

3. Open the browser's extensions page, enable Developer mode, and choose
   "Load unpacked". Pick this `extension/` folder.
4. Open the extension settings, paste the token, and click Test connection.

Firefox uses the same files with `manifest_version` 3 support; load it from
`about:debugging#/runtime/this-firefox`.

## How it behaves

- A small banner appears when a key-shaped value shows up on a page or in a field.
  Nothing is sent until you click Save to vault.
- The popup also lets you paste (or grab the current selection) and save manually.
- The receiver binds to 127.0.0.1 only. Requests from ordinary web pages are refused, and
  the extension must send the pairing token. The key is never logged, and the response
  only contains a masked preview.
- A key that is already in the vault is reported as a duplicate, not added twice. A new
  name that already exists gets a number instead of overwriting the old entry.

The receiver uses the same master password as the other command-line tools, so either
tick "Save it ... for the daily key check and command-line tools" when unlocking the app,
or set `KEYSCOUT_VAULT_PASSWORD` before starting it.
