// Send a key to the local KeyScout bridge. Nothing else is ever contacted.

const BRIDGE_URL = "http://127.0.0.1:8532/save";
const TOKEN_KEY = "keyscoutToken";
const PORT_KEY = "keyscoutPort";

async function endpoint() {
  const stored = await chrome.storage.local.get(PORT_KEY);
  const port = Number(stored[PORT_KEY]) || 8532;
  return { url: `http://127.0.0.1:${port}/save`, port };
}

async function saveKey(payload) {
  const { url } = await endpoint();
  const stored = await chrome.storage.local.get(TOKEN_KEY);
  const token = String(stored[TOKEN_KEY] || "").trim();
  const headers = { "Content-Type": "application/json" };
  if (token) headers["X-KeyScout-Token"] = token;

  try {
    const response = await fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify({
        key: payload.key,
        service: payload.service || "",
        name: payload.name || "",
        category: "Saved from browser"
      })
    });
    let data = null;
    try {
      data = await response.json();
    } catch (e) {
      data = null;
    }
    if (!response.ok) {
      return {
        ok: false,
        error: (data && data.error) || `KeyScout answered HTTP ${response.status}.`
      };
    }
    return data || { ok: false, error: "KeyScout returned an empty answer." };
  } catch (e) {
    return {
      ok: false,
      error: "The local KeyScout bridge is not running. Start it with: python3 browser_bridge.py"
    };
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.type !== "keyscout-save" || typeof message.key !== "string") {
    return false;
  }
  saveKey(message).then(sendResponse);
  return true;
});
