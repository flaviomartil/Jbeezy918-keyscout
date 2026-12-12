const keyEl = document.getElementById("key");
const serviceEl = document.getElementById("service");
const nameEl = document.getElementById("name");
const saveEl = document.getElementById("save");
const statusEl = document.getElementById("status");

function setStatus(text, kind) {
  statusEl.hidden = false;
  statusEl.className = "status" + (kind ? ` ${kind}` : "");
  statusEl.textContent = text;
}

function fake(value) {
  return value && value.length >= 8 && !/\s/.test(value);
}

document.getElementById("options").addEventListener("click", (event) => {
  event.preventDefault();
  chrome.runtime.openOptionsPage();
});

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const tab = tabs && tabs[0];
  if (!tab || !tab.id) return;
  chrome.scripting.executeScript(
    { target: { tabId: tab.id }, func: () => String(window.getSelection() || "") },
    (results) => {
      if (chrome.runtime.lastError || !results || !results[0]) return;
      const selection = results[0].result.trim();
      if (fake(selection)) keyEl.value = selection;
    }
  );
});

saveEl.addEventListener("click", () => {
  const key = keyEl.value.trim();
  if (!fake(key)) {
    setStatus("Enter the API key first.", "bad");
    return;
  }
  saveEl.disabled = true;
  setStatus("Saving...");
  chrome.runtime.sendMessage(
    {
      type: "keyscout-save",
      key,
      service: serviceEl.value.trim(),
      name: nameEl.value.trim()
    },
    (reply) => {
      saveEl.disabled = false;
      if (reply && reply.ok) {
        setStatus(
          reply.duplicate
            ? `Already in your vault as ${reply.name}.`
            : `Saved as ${reply.name} (${reply.masked}).`,
          "good"
        );
        keyEl.value = "";
      } else {
        setStatus((reply && reply.error) || "Could not reach KeyScout.", "bad");
      }
    }
  );
});
