const tokenEl = document.getElementById("token");
const portEl = document.getElementById("port");
const statusEl = document.getElementById("status");

function setStatus(text, kind) {
  statusEl.hidden = false;
  statusEl.className = "status" + (kind ? ` ${kind}` : "");
  statusEl.textContent = text;
}

function port() {
  return Number(portEl.value) || 8532;
}

chrome.storage.local.get(["keyscoutToken", "keyscoutPort"], (stored) => {
  tokenEl.value = String(stored.keyscoutToken || "");
  portEl.value = Number(stored.keyscoutPort) || 8532;
});

document.getElementById("save").addEventListener("click", () => {
  chrome.storage.local.set(
    { keyscoutToken: tokenEl.value.trim(), keyscoutPort: port() },
    () => setStatus("Saved.", "good")
  );
});

document.getElementById("test").addEventListener("click", async () => {
  setStatus("Checking the local bridge...");
  try {
    const response = await fetch(`http://127.0.0.1:${port()}/health`, { cache: "no-store" });
    const data = await response.json();
    setStatus(data && data.app === "keyscout"
      ? "Connected to the local KeyScout bridge."
      : "Something answered, but it is not KeyScout.", data && data.app === "keyscout" ? "good" : "bad");
  } catch (e) {
    setStatus("Not running. Start it with: python3 browser_bridge.py", "bad");
  }
});
