// Watch provider pages for a key you just created and offer to save it locally.
// The candidate is only sent when you click the KeyScout banner, and only to 127.0.0.1.

(() => {
  if (window.top !== window) return;
  if (["127.0.0.1", "localhost", "::1"].includes(location.hostname)) return;

  const PROVIDERS = [
    [/^sk-ant-[A-Za-z0-9_-]{20,}$/, "Anthropic"],
    [/^sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}$/, "OpenAI"],
    [/^sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}$/, "OpenAI"],
    [/^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}$/, "GitHub"],
    [/^github_pat_[A-Za-z0-9_]{50,}$/, "GitHub"],
    [/^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}$/, "Stripe"],
    [/^(?:AKIA|ASIA)[A-Z0-9]{16}$/, "AWS"],
    [/^AIza[A-Za-z0-9_-]{35}$/, "Google"],
    [/^xox[abposr]-[A-Za-z0-9-]{10,}$/, "Slack"],
    [/^xai-[A-Za-z0-9]{40,}$/, "xAI"],
    [/^gsk_[A-Za-z0-9]{40,}$/, "Groq"],
    [/^nvapi-[A-Za-z0-9_-]{40,}$/, "NVIDIA"],
    [/^hf_[A-Za-z0-9]{30,}$/, "Hugging Face"],
    [/^re_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}$/, "Resend"],
    [/^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$/, "SendGrid"],
    [/^SK[0-9a-fA-F]{32}$/, "Twilio"],
    [/^\d{6,12}:[A-Za-z0-9_-]{30,}$/, "Telegram Bot"]
  ];
  const PLACEHOLDER = /(?:x{6,}|your|example|placeholder|dummy|changeme|replace|<|\$\{|process\.env|os\.environ)/i;
  const GENERIC = /(?:api[_ -]?key|access[_ -]?key|secret[_ -]?key|auth[_ -]?token|api[_ -]?token|secret|token)\s*[:=]\s*["']?([A-Za-z0-9_\-+/=.]{20,})/i;
  const offered = new Set();
  let banner = null;

  function serviceFromHost() {
    const host = location.hostname.toLowerCase();
    const known = [
      [/openai\.com$/, "OpenAI"], [/anthropic\.com$/, "Anthropic"], [/github\.com$/, "GitHub"],
      [/stripe\.com$/, "Stripe"], [/groq\.com$/, "Groq"], [/x\.ai$/, "xAI"],
      [/nvidia\.com$/, "NVIDIA"], [/huggingface\.co$/, "Hugging Face"], [/resend\.com$/, "Resend"],
      [/sendgrid\.com$/, "SendGrid"], [/twilio\.com$/, "Twilio"], [/slack\.com$/, "Slack"],
      [/google\.com$|googleapis\.com$/, "Google"], [/elevenlabs\.io$/, "ElevenLabs"],
      [/deepgram\.com$/, "Deepgram"], [/replicate\.com$/, "Replicate"], [/mistral\.ai$/, "Mistral"],
      [/cohere\.com$/, "Cohere"], [/together\.xyz$/, "Together AI"], [/openrouter\.ai$/, "OpenRouter"]
    ];
    for (const [rx, name] of known) if (rx.test(host)) return name;
    const title = (document.title || "").split(/[|\-\u2013:]/)[0].trim();
    return title.slice(0, 60) || host;
  }

  function candidate(text) {
    const value = String(text || "").trim();
    if (value.length < 8 || value.length > 4000 || /\s/.test(value) || PLACEHOLDER.test(value)) {
      return null;
    }
    for (const [rx, service] of PROVIDERS) {
      if (rx.test(value)) return { key: value, service };
    }
    const match = GENERIC.exec(value);
    if (match && !PLACEHOLDER.test(match[1])) {
      return { key: match[1], service: serviceFromHost() };
    }
    return null;
  }

  function mask(value) {
    return value.length <= 12 ? "****" : `****${value.slice(-4)}`;
  }

  function removeBanner() {
    if (banner) {
      banner.remove();
      banner = null;
    }
  }

  function showBanner(found) {
    if (offered.has(found.key)) return;
    offered.add(found.key);
    removeBanner();

    const host = document.createElement("div");
    host.id = "keyscout-save-banner";
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `
      <style>
        :host { all: initial; }
        .box {
          position: fixed; z-index: 2147483647; right: 18px; bottom: 18px;
          width: 320px; padding: 14px 16px; border-radius: 12px;
          background: #0f172a; color: #f8fafc; font: 14px/1.4 -apple-system, Segoe UI, sans-serif;
          box-shadow: 0 10px 32px rgba(0,0,0,.35); border: 1px solid #334155;
        }
        strong { display: block; margin-bottom: 4px; font-size: 15px; }
        .hint { color: #cbd5e1; margin-bottom: 12px; }
        button { cursor: pointer; border-radius: 8px; padding: 7px 11px; font: inherit; border: 0; }
        .save { background: #4f46e5; color: white; font-weight: 600; }
        .later { background: transparent; color: #cbd5e1; margin-left: 6px; }
        .status { margin-top: 10px; color: #a7f3d0; }
        .status.bad { color: #fca5a5; }
      </style>
      <div class="box" role="dialog" aria-label="Save key to KeyScout">
        <strong>Save this key to KeyScout?</strong>
        <div class="hint">${escapeHtml(found.service)} &middot; ${escapeHtml(mask(found.key))}. It stays on this computer.</div>
        <button class="save">Save to vault</button><button class="later">Not now</button>
        <div class="status" hidden></div>
      </div>`;

    const status = root.querySelector(".status");
    root.querySelector(".later").addEventListener("click", removeBanner);
    root.querySelector(".save").addEventListener("click", () => {
      root.querySelector(".save").disabled = true;
      status.hidden = false;
      status.className = "status";
      status.textContent = "Saving...";
      chrome.runtime.sendMessage(
        { type: "keyscout-save", key: found.key, service: found.service },
        (reply) => {
          if (reply && reply.ok) {
            status.textContent = reply.duplicate
              ? `Already in your vault as ${reply.name}.`
              : `Saved as ${reply.name} (${reply.masked}).`;
            setTimeout(removeBanner, 2200);
          } else {
            status.className = "status bad";
            status.textContent = (reply && reply.error) || "Could not reach KeyScout.";
            root.querySelector(".save").disabled = false;
          }
        }
      );
    });
    document.documentElement.appendChild(host);
    banner = host;
    setTimeout(() => { if (banner === host) removeBanner(); }, 30000);
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (c) => (
      { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
    ));
  }

  function inspect(value) {
    const found = candidate(value);
    if (found) showBanner(found);
  }

  function inspectInput(target) {
    if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA") && target.value) {
      inspect(target.value);
    }
  }

  document.addEventListener("input", (event) => inspectInput(event.target), true);
  document.addEventListener("change", (event) => inspectInput(event.target), true);
  document.addEventListener("paste", (event) => {
    const text = event.clipboardData && event.clipboardData.getData("text");
    if (text) setTimeout(() => inspect(text), 0);
  }, true);

  let timer = null;
  const observer = new MutationObserver((mutations) => {
    let text = "";
    for (const mutation of mutations) {
      for (const node of mutation.addedNodes) {
        if (node.nodeType === Node.TEXT_NODE) text += node.nodeValue;
        else if (node.nodeType === Node.ELEMENT_NODE && node.innerText) text += `\n${node.innerText}`;
      }
    }
    if (!text) return;
    clearTimeout(timer);
    timer = setTimeout(() => {
      for (const line of text.split(/\n+/).slice(0, 200)) inspect(line);
    }, 400);
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });
})();
