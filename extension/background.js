// PQC Checker - background service worker.
//
// Chrome doesn't expose TLS details to normal extension APIs, so this attaches
// the Chrome DevTools Protocol (chrome.debugger) to each tab and reads the
// negotiated key exchange group from Network.responseReceived securityDetails,
// and the certificate chain from Network.getCertificate (to flag ECDSA P-256
// CA keys, which Chrome plans to distrust from March 15, 2027).
// Results are tied to the page when Chrome commits the navigation, so redirects,
// iframes and pages opened from the New Tab page are attributed correctly.
// Everything stays on your machine: no data is sent anywhere.

const PROTOCOL_VERSION = "1.3";

// --- Classification -------------------------------------------------------

function isPQGroup(group) {
  return !!group && /MLKEM|Kyber/i.test(group);
}

function isLegacyKyber(group) {
  return !!group && /Kyber/i.test(group);
}

// TLS SignatureScheme code points (RFC 8446 + ML-DSA draft) -> description.
const SIG_ALGS = {
  0x0401: { name: "RSA PKCS#1 SHA-256", note: "RSA (key size not shown)" },
  0x0501: { name: "RSA PKCS#1 SHA-384", note: "RSA (key size not shown)" },
  0x0601: { name: "RSA PKCS#1 SHA-512", note: "RSA (key size not shown)" },
  0x0804: { name: "RSA-PSS SHA-256", note: "RSA (key size not shown)" },
  0x0805: { name: "RSA-PSS SHA-384", note: "RSA (key size not shown)" },
  0x0806: { name: "RSA-PSS SHA-512", note: "RSA (key size not shown)" },
  0x0809: { name: "RSA-PSS-PSS SHA-256", note: "RSA (key size not shown)" },
  0x0403: { name: "ECDSA P-256", note: "256-bit curve (flagged in NSA's Dec 2026 advisory)", weak: true },
  0x0503: { name: "ECDSA P-384", note: "Interim fallback in NSA's Dec 2026 advisory" },
  0x0603: { name: "ECDSA P-521", note: "Not flagged" },
  0x0807: { name: "Ed25519", note: "256-bit curve (flagged in NSA's Dec 2026 advisory)", weak: true },
  0x0808: { name: "Ed448", note: "" },
  0x0904: { name: "ML-DSA-44", note: "Post-quantum signature", pq: true },
  0x0905: { name: "ML-DSA-65", note: "Post-quantum signature", pq: true },
  0x0906: { name: "ML-DSA-87", note: "Post-quantum signature", pq: true }
};

function describeSig(code) {
  if (code === undefined || code === null || code === 0) return null;
  const hex = "0x" + code.toString(16).padStart(4, "0");
  const info = SIG_ALGS[code];
  return info ? { ...info, code: hex } : { name: "Unknown (" + hex + ")", note: "", code: hex };
}

// details: a DevTools SecurityDetails / CertificateSecurityState object.
function classify(details) {
  const group = details.keyExchangeGroup || "";
  const protocol = details.protocol || "";
  const pq = isPQGroup(group);
  return {
    protocol,
    keyExchange: details.keyExchange || "",
    keyExchangeGroup: group || "(not reported)",
    cipher: details.cipher || "",
    issuer: details.issuer || "",
    subjectName: details.subjectName || "",
    signature: describeSig(details.serverSignatureAlgorithm),
    pq,
    legacyKyber: isLegacyKyber(group),
    verdict: pq ? "pq" : "classic"
  };
}

// --- Certificate chain ------------------------------------------------------
// Chrome plans to stop trusting CA keys on ECDSA P-256 from March 15, 2027
// (Chrome Security blog, Dec 3, 2026). What counts is the key of every CA in
// the chain (intermediates and root), not the site's own key. securityDetails
// doesn't include the chain, so it comes from Network.getCertificate (base64
// DER, leaf first) and is parsed here.

const P256_CA_DISTRUST_DATE = "March 15, 2027";

const KEY_OIDS = {
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.113549.1.1.10": "RSA-PSS",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87"
};
const EC_CURVES = {
  "1.2.840.10045.3.1.7": "P-256",
  "1.3.132.0.34": "P-384",
  "1.3.132.0.35": "P-521"
};

// Minimal DER reader: just enough to find a certificate's subject and key.
function derNode(buf, pos) {
  let len = buf[pos + 1], p = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p++];
  }
  if (p + len > buf.length) throw new Error("truncated DER");
  return { tag: buf[pos], start: p, end: p + len };
}

function derChildren(buf, node) {
  const out = [];
  for (let p = node.start; p < node.end; ) {
    const c = derNode(buf, p);
    out.push(c);
    p = c.end;
  }
  return out;
}

function derOid(buf, node) {
  const parts = [];
  let v = 0;
  for (let p = node.start; p < node.end; p++) {
    v = v * 128 + (buf[p] & 0x7f);
    if (!(buf[p] & 0x80)) {
      if (!parts.length) parts.push(v < 80 ? Math.floor(v / 40) : 2, v < 80 ? v % 40 : v - 80);
      else parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}

function derText(buf, node) {
  return new TextDecoder().decode(buf.subarray(node.start, node.end));
}

// Common name (or organization) from an X.509 Name.
function nameOf(buf, name) {
  const attrs = {};
  for (const set of derChildren(buf, name)) {
    for (const atv of derChildren(buf, set)) {
      const [type, value] = derChildren(buf, atv);
      attrs[derOid(buf, type)] = derText(buf, value);
    }
  }
  return attrs["2.5.4.3"] || attrs["2.5.4.10"] || "(unnamed)";
}

// Description of a SubjectPublicKeyInfo: "ECDSA P-256", "RSA 2048", ...
function keyOf(buf, spki) {
  const [alg, bits] = derChildren(buf, spki);
  const [algOid, params] = derChildren(buf, alg);
  const oid = derOid(buf, algOid);
  if (oid === "1.2.840.10045.2.1") {
    const curve = params && params.tag === 0x06 ? derOid(buf, params) : "";
    return { key: "ECDSA " + (EC_CURVES[curve] || curve || "(explicit curve)"), p256: curve === "1.2.840.10045.3.1.7" };
  }
  const name = KEY_OIDS[oid];
  if (name && name.startsWith("RSA")) {
    // BIT STRING: one byte of unused bits, then SEQUENCE { modulus, exponent }.
    const [modulus] = derChildren(buf, derNode(buf, bits.start + 1));
    let s = modulus.start;
    while (s < modulus.end && buf[s] === 0) s++;
    const size = (modulus.end - s - 1) * 8 + (32 - Math.clz32(buf[s]));
    return { key: name + " " + size, p256: false };
  }
  return { key: name || "Unknown key (" + oid + ")", p256: false };
}

function parseCert(b64) {
  try {
    const bin = atob(b64);
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    const [tbs] = derChildren(buf, derNode(buf, 0));
    const f = derChildren(buf, tbs);
    const i = f[0].tag === 0xa0 ? 1 : 0; // optional [0] version
    // serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    return { name: nameOf(buf, f[i + 4]), issuer: nameOf(buf, f[i + 2]), ...keyOf(buf, f[i + 5]) };
  } catch (e) {
    return { name: "(unreadable certificate)", issuer: "", key: "unknown", p256: false };
  }
}

// cas: every certificate after the leaf (intermediates, then the root).
// Chrome returns the chain the server sent, which usually stops before the
// root; then missingRoot names the root that couldn't be checked.
function summarizeChain(b64certs) {
  if (!b64certs || !b64certs.length) return null;
  const certs = b64certs.map(parseCert);
  const [leaf, ...cas] = certs;
  const last = certs[certs.length - 1];
  const missingRoot = last.issuer && last.issuer !== last.name ? last.issuer : "";
  return { leaf, cas, missingRoot, caP256: cas.some(c => c.p256) };
}

// --- Storage ------------------------------------------------------------------
// Per-tab results live in session storage so they survive service-worker
// restarts. A per-host cache covers pages that load without a network
// request (back/forward cache, HTTP cache) or before monitoring attached.

// In-memory copy is the source of truth while the worker runs, so that
// concurrent events update the same object instead of overwriting each other.
const tabStates = new Map();

async function getTabState(tabId) {
  if (tabStates.has(tabId)) return tabStates.get(tabId);
  const key = "tab:" + tabId;
  const stored = (await chrome.storage.session.get(key))[key] || null;
  if (!tabStates.has(tabId) && stored) tabStates.set(tabId, stored);
  return tabStates.get(tabId) || null;
}

async function setTabState(tabId, state) {
  tabStates.set(tabId, state);
  await chrome.storage.session.set({ ["tab:" + tabId]: state });
}

async function getHostResult(host) {
  const key = "host:" + host;
  return (await chrome.storage.session.get(key))[key] || null;
}

async function setHostResult(host, result) {
  await chrome.storage.session.set({ ["host:" + host]: result });
}

async function getSettings() {
  return chrome.storage.local.get({ notify: true, enabled: true });
}

function hostOf(url) {
  try { return new URL(url).host; } catch (e) { return ""; }
}

function isWebUrl(url) {
  return typeof url === "string" && /^https?:\/\//i.test(url);
}

// --- Badge and notifications ---------------------------------------------

async function updateBadge(tabId, state) {
  let text = "", color = "#9e9e9e", title = "PQC Checker";
  const main = state && state.main;
  const caWarning = main && main.chain && main.chain.caP256
    ? "Chrome plans to distrust this site's certificate from " + P256_CA_DISTRUST_DATE + " (ECDSA P-256 CA key)"
    : "";
  if (main && main.verdict === "pq" && caWarning) {
    text = "CA"; color = "#e65100";
    title = "Post-quantum key exchange, but " + caWarning;
  } else if (main && main.verdict === "pq") {
    text = "PQ"; color = "#2e7d32";
    title = "Post-quantum key exchange: " + main.keyExchangeGroup;
  } else if (main && main.verdict === "classic") {
    text = "!"; color = "#c62828";
    title = "NOT post-quantum: " + main.keyExchangeGroup + (caWarning ? ". " + caWarning : "");
  } else if (main && main.verdict === "insecure") {
    text = "HTTP"; color = "#b71c1c";
    title = "Unencrypted connection (HTTP)";
  }
  try {
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
    await chrome.action.setTitle({ tabId, title });
  } catch (e) { /* tab closed */ }
}

async function maybeNotify(host, main) {
  const { notify } = await getSettings();
  if (!notify || !main || main.verdict === "pq") return;
  const key = "notified:" + host; // once per site per browser session
  if ((await chrome.storage.session.get(key))[key]) return;
  await chrome.storage.session.set({ [key]: true });
  const msg = main.verdict === "insecure"
    ? "This site is not encrypted at all (HTTP)."
    : "Key exchange: " + main.keyExchangeGroup + " (" + (main.protocol || "TLS") + "). " +
      "Traffic could be recorded now and decrypted later.";
  chrome.notifications.create("pqc-" + host + "-" + Date.now(), {
    type: "basic", iconUrl: "icons/icon128.png",
    title: "Not post-quantum: " + host, message: msg, priority: 1
  });
}

async function maybeNotifyCA(host, main) {
  const { notify } = await getSettings();
  if (!notify || !main.chain || !main.chain.caP256) return;
  const key = "notifiedCA:" + host; // once per site per browser session
  if ((await chrome.storage.session.get(key))[key]) return;
  await chrome.storage.session.set({ [key]: true });
  const ca = main.chain.cas.find(c => c.p256);
  chrome.notifications.create("pqc-ca-" + host + "-" + Date.now(), {
    type: "basic", iconUrl: "icons/icon128.png",
    title: "Certificate to be distrusted: " + host,
    message: "Chrome plans to stop trusting ECDSA P-256 CA keys from " + P256_CA_DISTRUST_DATE +
      ". This site's certificate chain includes " + ca.name + " (P-256).",
    priority: 1
  });
}

// Add the certificate chain to the tab's page result, once per origin.
const chainByOrigin = new Map(); // origin -> summarizeChain() result

async function checkChain(tabId) {
  const state = await getTabState(tabId);
  if (!state || !state.main || state.main.verdict === "insecure" || state.main.chain || !attached.has(tabId)) return;
  const origin = new URL(state.url).origin;
  let chain = chainByOrigin.get(origin);
  if (!chain) {
    try {
      const { tableNames } = await chrome.debugger.sendCommand({ tabId }, "Network.getCertificate", { origin });
      chain = summarizeChain(tableNames);
    } catch (e) { return; }
    if (!chain) return;
    chainByOrigin.set(origin, chain);
  }
  // The page may have changed while we waited.
  const cur = await getTabState(tabId);
  if (!cur || cur.url !== state.url || !cur.main || cur.main.chain) return;
  cur.main = { ...cur.main, chain };
  await setTabState(tabId, cur);
  if (!cur.main.fromCache) await setHostResult(cur.host, cur.main);
  await updateBadge(tabId, cur);
  await maybeNotifyCA(cur.host, cur.main);
}

// --- Recording results -----------------------------------------------------

// Called when the tab's top-level page commits (possibly more than once for
// the same page, from different events).
async function commitMain(tabId, url, result) {
  const host = hostOf(url);
  const prev = await getTabState(tabId);
  if (prev && prev.url === url && prev.main && !prev.main.fromCache &&
      (!result || result.fromCache || result.keyExchangeGroup === prev.main.keyExchangeGroup)) {
    await updateBadge(tabId, prev); // already recorded; keep subresources
    return;
  }
  const state = { url, host, main: result || null, checkedAt: Date.now(), subresources: {} };
  await setTabState(tabId, state);
  await updateBadge(tabId, state);
  if (result) await maybeNotify(host, result);
  checkChain(tabId);
}

// Fill in the page result on an already-committed page, keeping what else
// has been recorded for it.
async function fillMain(tabId, state, result) {
  state.main = result;
  state.checkedAt = Date.now();
  await setTabState(tabId, state);
  await updateBadge(tabId, state);
  await maybeNotify(state.host, result);
  checkChain(tabId);
}

// Last TLS result seen per tab and host, from any request (page, image,
// script, favicon). Requests to the same site normally share one TLS
// connection, so they report the same key exchange as the page itself.
const lastTls = new Map(); // "tabId|host" -> result

// If nothing has told us about the page's connection shortly after it
// committed (monitoring attached too late), ask the page to fetch its favicon.
function scheduleProbe(tabId, url) {
  setTimeout(async () => {
    const state = await getTabState(tabId);
    if (!state || state.url !== url || (state.main && !state.main.fromCache) || !attached.has(tabId)) return;
    try {
      await chrome.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
        expression: "fetch(location.origin + '/favicon.ico', {cache: 'no-store', credentials: 'omit', mode: 'no-cors'}).catch(() => {}); 0"
      });
    } catch (e) {}
  }, 1500);
}

async function recordSubresource(tabId, url, result) {
  const host = hostOf(url);
  if (!host || !result) return;
  const state = await getTabState(tabId);
  if (!state || state.host === host) return; // the page's own host is covered by main
  const existing = state.subresources[host];
  if (!existing || (existing.pq && !result.pq)) { // keep the worst result per host
    state.subresources[host] = { pq: result.pq, group: result.keyExchangeGroup };
    await setTabState(tabId, state);
  }
}

// Document responses wait here until Chrome commits the navigation, so that
// redirects and iframes are attributed to the right frame.
const pendingDocs = new Map(); // "tabId:loaderId" -> { url, result }
const pendingByUrl = new Map(); // "tabId|url" -> result (for commits seen via webNavigation)
const subframeCommits = new Set(); // "tabId|url" of iframes Chrome has committed

function stripHash(url) { return String(url).split("#")[0]; }

// Resolve the page result once Chrome reports the top-level commit.
async function resolveCommit(tabId, url) {
  const key = tabId + "|" + stripHash(url);
  let result = pendingByUrl.get(key) || lastTls.get(tabId + "|" + hostOf(url)) || null;
  if (!result) {
    const cached = await getHostResult(hostOf(url));
    if (cached) result = { ...cached, fromCache: true };
  }
  await commitMain(tabId, stripHash(url), result);
  if (!result || result.fromCache) scheduleProbe(tabId, stripHash(url));
}

function docResult(resp) {
  if (resp.url.startsWith("http://")) {
    return { verdict: "insecure", pq: false, keyExchangeGroup: "none (HTTP)", protocol: "" };
  }
  return resp.securityDetails ? classify(resp.securityDetails) : null;
}

// --- Debugger attachment ----------------------------------------------------

const attached = new Set();
const userDetached = new Set(); // tabs where the user dismissed the debugging banner

async function enableDomains(tabId) {
  for (const domain of ["Network", "Page"]) {
    try { await chrome.debugger.sendCommand({ tabId }, domain + ".enable", {}); } catch (e) {}
  }
}

async function attach(tabId) {
  if (attached.has(tabId) || userDetached.has(tabId)) return;
  const { enabled } = await getSettings();
  if (!enabled) return;
  try {
    await chrome.debugger.attach({ tabId }, PROTOCOL_VERSION);
    attached.add(tabId);
    await enableDomains(tabId);
    // A page that was already open before we attached: check it now.
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    if (tab && isWebUrl(tab.url) && tab.status === "complete") {
      const state = await getTabState(tabId);
      if (!state || state.host !== hostOf(tab.url) || !state.main) await resolveCommit(tabId, tab.url);
    }
  } catch (e) {
    const m = String(e && e.message);
    if (m.includes("Another debugger is already attached")) {
      // Usually our own session from before a service-worker restart.
      attached.add(tabId);
      await enableDomains(tabId);
    }
    // Otherwise it's a page Chrome won't let extensions debug (chrome://, the
    // New Tab page, the Web Store). We'll try again when the tab navigates.
  }
}

async function detachAll() {
  for (const tabId of Array.from(attached)) {
    try { await chrome.debugger.detach({ tabId }); } catch (e) {}
    attached.delete(tabId);
  }
}

async function attachAll() {
  for (const t of await chrome.tabs.query({})) {
    if (t.id !== undefined && (isWebUrl(t.url) || t.url === "about:blank" || t.url === "")) await attach(t.id);
  }
}

chrome.debugger.onEvent.addListener(async (source, method, params) => {
  const tabId = source.tabId;
  if (tabId === undefined) return;

  if (method === "Network.responseReceived") {
    const resp = params.response;
    if (!resp || !isWebUrl(resp.url)) return;
    if (params.type === "Document") {
      const result = docResult(resp);
      pendingDocs.set(tabId + ":" + params.loaderId, { url: resp.url, result });
      if (result && subframeCommits.has(tabId + "|" + stripHash(resp.url))) {
        // An iframe page (its commit was reported first).
        await recordSubresource(tabId, resp.url, result);
        return;
      }
      if (result) {
        pendingByUrl.set(tabId + "|" + stripHash(resp.url), result);
        await setHostResult(hostOf(resp.url), result);
        // If the commit was already handled before this response arrived
        // (events can be delivered out of order), fill in the result now.
        const state = await getTabState(tabId);
        if (state && state.url === stripHash(resp.url) && (!state.main || state.main.fromCache)) {
          await fillMain(tabId, state, result);
        }
      }
    } else if (resp.securityDetails) {
      const result = classify(resp.securityDetails);
      const host = hostOf(resp.url);
      lastTls.set(tabId + "|" + host, result);
      const state = await getTabState(tabId);
      if (state && state.host === host && (!state.main || state.main.fromCache)) {
        // Same site as the page: tells us the page's own connection.
        await setHostResult(host, result);
        await fillMain(tabId, state, result);
      } else {
        await recordSubresource(tabId, resp.url, result);
      }
    }
    return;
  }

  if (method === "Page.frameNavigated") {
    const frame = params.frame;
    if (!frame || !isWebUrl(frame.url)) return;
    const key = tabId + ":" + frame.loaderId;
    const pending = pendingDocs.get(key);
    pendingDocs.delete(key);
    if (frame.parentId) {
      // An iframe: counts as another server the page loaded from.
      if (pending && pending.result) await recordSubresource(tabId, pending.url, pending.result);
      return;
    }
    if (pending && pending.result) {
      await commitMain(tabId, stripHash(frame.url), pending.result);
    } else {
      // No network response seen (cache, or monitoring attached late):
      // fall back to the last result for this site.
      await resolveCommit(tabId, frame.url);
    }
    return;
  }
});

chrome.debugger.onDetach.addListener((source, reason) => {
  if (source.tabId === undefined) return;
  attached.delete(source.tabId);
  if (reason === "canceled_by_user") userDetached.add(source.tabId);
});

// --- Tab lifecycle ------------------------------------------------------------

// Attach as early as possible: when a tab is created, and before each
// navigation's network request starts.
chrome.tabs.onCreated.addListener((tab) => { if (tab.id !== undefined) attach(tab.id); });

chrome.webNavigation.onBeforeNavigate.addListener((d) => {
  if (d.frameId === 0 && isWebUrl(d.url)) attach(d.tabId);
});

// The extension API always reports the commit, even when the debugger
// session was still starting up and missed Page.frameNavigated.
chrome.webNavigation.onCommitted.addListener(async (d) => {
  if (!isWebUrl(d.url)) return;
  if (d.frameId === 0) return resolveCommit(d.tabId, d.url);
  // An iframe (including cross-site ones that run in their own process).
  const key = d.tabId + "|" + stripHash(d.url);
  subframeCommits.add(key);
  const result = pendingByUrl.get(key);
  if (result) await recordSubresource(d.tabId, d.url, result);
});

chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  if (info.status === "loading" && isWebUrl(tab.url)) attach(tabId);
  if (info.status === "complete") {
    // Chrome resets a tab's badge on navigation; re-apply ours.
    const state = await getTabState(tabId);
    if (state && state.host === hostOf(tab.url)) await updateBadge(tabId, state);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  attached.delete(tabId);
  userDetached.delete(tabId);
  chrome.storage.session.remove("tab:" + tabId);
  for (const k of pendingDocs.keys()) if (k.startsWith(tabId + ":")) pendingDocs.delete(k);
  for (const k of pendingByUrl.keys()) if (k.startsWith(tabId + "|")) pendingByUrl.delete(k);
  for (const k of lastTls.keys()) if (k.startsWith(tabId + "|")) lastTls.delete(k);
  tabStates.delete(tabId);
  for (const k of subframeCommits) if (k.startsWith(tabId + "|")) subframeCommits.delete(k);
});

chrome.runtime.onInstalled.addListener(() => { attachAll(); });
chrome.runtime.onStartup.addListener(() => { attachAll(); });
attachAll();

// --- Messages from the popup --------------------------------------------------

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (msg.type === "getState") {
      sendResponse({ state: await getTabState(msg.tabId), settings: await getSettings(),
                     userDetached: userDetached.has(msg.tabId) });
    } else if (msg.type === "setSettings") {
      await chrome.storage.local.set(msg.settings);
      if (msg.settings.enabled === false) await detachAll();
      if (msg.settings.enabled === true) { userDetached.clear(); await attachAll(); }
      sendResponse({ ok: true });
    } else if (msg.type === "recheck") {
      userDetached.delete(msg.tabId);
      await attach(msg.tabId);
      await chrome.tabs.reload(msg.tabId, { bypassCache: true });
      sendResponse({ ok: true });
    }
  })();
  return true; // async response
});
