function el(tag, attrs, text) {
  const e = document.createElement(tag);
  Object.assign(e, attrs || {});
  if (text !== undefined) e.textContent = text;
  return e;
}

function row(table, label, value, cls) {
  const tr = el("tr");
  tr.append(el("td", {}, label));
  const td = el("td", {}, value);
  if (cls) td.className = cls;
  tr.append(td);
  table.append(tr);
}

async function currentTab() {
  // popup.html?tabId=N shows a specific tab (handy for testing in a full tab).
  const id = Number(new URLSearchParams(location.search).get("tabId"));
  if (id) return chrome.tabs.get(id);
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function render() {
  const tab = await currentTab();
  const { state, settings, userDetached } = await chrome.runtime.sendMessage({ type: "getState", tabId: tab.id });

  document.getElementById("notify").checked = settings.notify;
  document.getElementById("enabled").checked = settings.enabled;

  const hdr = document.getElementById("hdr");
  const headline = document.getElementById("headline");
  const host = document.getElementById("host");
  const details = document.getElementById("details");
  details.textContent = "";

  let pageHost = "";
  try { pageHost = new URL(tab.url).host; } catch (e) {}
  host.textContent = pageHost || tab.url || "";

  if (!/^https?:/.test(tab.url || "")) {
    hdr.className = "unknown";
    headline.textContent = "Not a website";
    details.append(el("p", { className: "note" }, "Browser pages can't be checked."));
    return;
  }

  const main = state && state.host === pageHost ? state.main : null;

  if (!settings.enabled) {
    hdr.className = "unknown";
    headline.textContent = "Monitoring is off";
    return;
  }

  if (!main) {
    hdr.className = "unknown";
    headline.textContent = "No result yet";
    details.append(el("p", { className: "note" }, userDetached
      ? "You dismissed the debugging banner for this tab, so it isn't being monitored. Click Re-check to resume."
      : "This page loaded before monitoring started, or came from cache. Click Re-check to reload it."));
    return;
  }

  const chain = main.chain;
  const caP256 = !!(chain && chain.caP256);
  hdr.className = main.verdict === "pq" && caP256 ? "ca" : main.verdict;
  headline.textContent = main.verdict === "pq" ? (caP256 ? "Post-quantum, but CA to be distrusted" : "Post-quantum protected")
    : main.verdict === "insecure" ? "Not encrypted (HTTP)"
    : "Not post-quantum";

  if (caP256) {
    const ca = chain.cas.find(c => c.p256);
    details.append(el("p", { className: "alert" },
      "From March 15, 2027, Chrome plans to stop trusting CA keys that use ECDSA P-256 and to show a " +
      "full-page warning instead of this site. Its certificate chain includes " + ca.name +
      " (P-256). The site needs a certificate from a CA without a P-256 key."));
  }

  const table = el("table");
  row(table, "Key exchange", main.keyExchangeGroup, main.pq ? "ok" : "warn");
  if (main.protocol) row(table, "Protocol", main.protocol);
  if (main.cipher) row(table, "Cipher", main.cipher);
  if (main.signature) {
    row(table, "Certificate signature", main.signature.name + (main.signature.note ? " — " + main.signature.note : ""),
        main.signature.weak ? "warn" : (main.signature.pq ? "ok" : ""));
  }
  if (main.issuer) row(table, "Issued by", main.issuer);
  details.append(table);
  if (main.fromCache) {
    details.append(el("p", { className: "note" },
      "This page came from cache, so this is the result from your last visit to the site. Click Re-check for a fresh check."));
  }

  if (main.verdict === "pq") {
    details.append(el("p", { className: "note" }, main.legacyKyber
      ? "Uses an older draft Kyber hybrid. Still post-quantum, but the server should move to X25519MLKEM768."
      : "Your traffic to this site is protected against later decryption, even by a future quantum computer or a break of the classic curve. The certificate itself still uses classic cryptography, as on every public site today."));
  } else if (main.verdict === "classic") {
    details.append(el("p", { className: "note" },
      "Traffic to this site relies only on classic key exchange. Someone who records it today could decrypt it later if that maths is broken. Avoid sending highly sensitive information here, or use a VPN that supports post-quantum key exchange."));
  }

  if (chain && (chain.cas.length || chain.missingRoot)) {
    details.append(el("h2", {}, "Certificate chain (CA keys)"));
    const ul = el("ul");
    for (const ca of chain.cas) ul.append(el("li", { className: ca.p256 ? "warn" : "" }, ca.name + " — " + ca.key));
    if (chain.missingRoot) {
      ul.append(el("li", { className: "note" }, chain.missingRoot + " — root not sent by the server, not checked"));
    }
    details.append(ul);
  }

  const subs = state.subresources || {};
  const hosts = Object.keys(subs);
  if (hosts.length) {
    const weak = hosts.filter(h => !subs[h].pq);
    details.append(el("h2", {}, "Other servers this page loaded from: " + (hosts.length - weak.length) + " of " + hosts.length + " post-quantum"));
    if (weak.length) {
      const ul = el("ul");
      for (const h of weak.sort()) ul.append(el("li", { className: "warn" }, h + " — " + subs[h].group));
      details.append(ul);
    }
  }
}

document.getElementById("notify").addEventListener("change", async (e) => {
  await chrome.runtime.sendMessage({ type: "setSettings", settings: { notify: e.target.checked } });
});
document.getElementById("enabled").addEventListener("change", async (e) => {
  await chrome.runtime.sendMessage({ type: "setSettings", settings: { enabled: e.target.checked } });
  render();
});
document.getElementById("recheck").addEventListener("click", async () => {
  const tab = await currentTab();
  await chrome.runtime.sendMessage({ type: "recheck", tabId: tab.id });
  window.close();
});

render();
