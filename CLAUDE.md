# PQC Checker

Chrome extension (Manifest V3) that shows whether each site uses post-quantum
(ML-KEM) TLS key exchange, and warns when it doesn't. Plain JavaScript, no
build step, no dependencies, no network calls of its own.

## Why it exists

Built in December 2026, after the NSA / CISA / ONCD statement of Dec 2, 2026
that AI companies had disclosed "recent discoveries that impact the security
of some cryptographic systems currently in use", plus NSA advisory PP-26-4956
urging immediate migration to post-quantum cryptography. That advisory flags
elliptic curves other than P-384/P-521 and EdDSA, with P-384 and RSA-3072+ as
interim fallbacks. No public break of RSA or ECC has been shown. The extension
lets a consumer see which sites protect traffic with a post-quantum hybrid
(so recorded traffic can't be decrypted later).

## Files

- `manifest.json`: permissions `debugger`, `tabs`, `webNavigation`, `notifications`, `storage`.
- `background.js`: service worker; all detection logic.
- `popup.html` / `popup.js`: details panel for the active tab.
- `icons/`: 16/32/48/128 px PNGs.
- `tests/`: local TLS test servers (Go) and an end-to-end Playwright test. **Not part of the extension**: exclude from the Web Store zip.

## How detection works (background.js)

Chrome exposes no TLS details to normal extension APIs, so the extension
attaches the DevTools protocol to each tab with `chrome.debugger` (protocol
1.3) and enables the `Network` and `Page` domains.

- **Classification:** `Network.responseReceived` → `response.securityDetails.keyExchangeGroup`.
  A group matching `/MLKEM|Kyber/i` is post-quantum (X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, legacy X25519Kyber768Draft00).
  `serverSignatureAlgorithm` is mapped to a name via `SIG_ALGS`. P-256
  (0x0403) and Ed25519 (0x0807) are marked as flagged by the NSA advisory;
  ML-DSA code points 0x0904-0x0906 come from the IETF draft.
- **Results are tied to the page at commit time, not when the response arrives.**
  Document responses are buffered (`pendingDocs` by loaderId, `pendingByUrl`
  by tab+URL) and resolved on `Page.frameNavigated` (main frame) or
  `chrome.webNavigation.onCommitted` (frameId 0). Both paths are needed; see the pitfalls below.
- **Fallbacks when the page's own response was missed:**
  1. Any later response from the same host on that tab (`lastTls`; same TLS connection, same group) fills in the result via `fillMain`.
  2. A per-host cache (`host:` keys in session storage) marked `fromCache` (shown in the popup).
  3. `scheduleProbe`: after 1.5 s with no result, `Runtime.evaluate` makes the page fetch its own `/favicon.ico` (no-cors, no credentials).
- **Iframes:** `webNavigation.onCommitted` with frameId > 0 adds to `subframeCommits`. Matching Document responses are recorded as other servers ("subresources") in either arrival order.
- **State:** the in-memory `tabStates` Map is the source of truth, written through to `chrome.storage.session` (survives service-worker restarts). This avoids lost updates from concurrent events.
- **Badge:** green `PQ`, red `!`, red `HTTP`. It's re-applied on `tabs.onUpdated` status `complete`, because Chrome resets per-tab badges on navigation.
- **Notifications:** once per host per browser session, toggle in the popup (`notify` in `chrome.storage.local`). `enabled` toggles monitoring (detaches all).
- If the user clicks **Cancel** on Chrome's debugging bar (`onDetach` reason `canceled_by_user`), that tab is left alone until **Re-check**.

## Pitfalls already hit (don't regress these)

1. **Redirects** (`example.com` → `https://www.example.com`): don't match the response URL against `tab.url` (it's still the previous page during navigation). Resolve at commit.
2. **New Tab page**: extensions can't attach to `chrome://` pages, so a navigation typed into a new tab starts before attach completes. Attach on `tabs.onCreated` and `webNavigation.onBeforeNavigate`. The `Page.frameNavigated` for that first load is often missed, which is why `webNavigation.onCommitted` is also handled.
3. **Badge cleared by Chrome on commit**: set it after commit and again on `status: complete`.
4. **`Security.enable` is not available to extensions** ("'Security.enable' wasn't found"). Don't rely on `Security.visibleSecurityStateChanged`.
5. **Cross-site iframes run out of process (OOPIF)**: their `Page.frameNavigated` never reaches the tab's debugger session, and main-frame-ID matching was flaky for new tabs. Use `webNavigation.onCommitted` frameId > 0.
6. **"Another debugger is already attached"** usually means our own session from before a service-worker restart: treat it as attached and re-enable the domains.
7. A test that waits before navigating hides race conditions. The original version passed such a test but failed in real browsing. Keep tests navigating immediately.

## Testing

```bash
cd tests && go run ./servers &        # :8443 PQ, :8444 classic, :8445 iframe page, :8080 redirect
cd .. && pip install playwright
CHROME=/path/to/chrome-for-testing python3 tests/test_extension.py
# headless Linux: xvfb-run -a python3 tests/test_extension.py
```

Branded Google Chrome (137+) ignores `--load-extension`. Use Chrome for
Testing or Chromium. Extensions need a headed browser (use xvfb on servers).
The test covers: redirect to another host, navigation from the New Tab page,
a classic site in a new tab, the next site in the same tab, the back button,
a page with a classic cross-site iframe (must be listed as another server),
and a page already open when monitoring is switched on. All 8 checks must pass.

Manual check: `chrome://extensions` → Developer mode → Load unpacked → this
folder, then browse real sites (most large sites and CDNs are PQ already).

## Publishing to the Chrome Web Store: status and to-do

Not yet submitted. Remaining work:

- [ ] Remove the test hook in `popup.js` (`currentTab()` reads `?tabId=`; used only by automated screenshots).
- [ ] Privacy policy page (e.g. GitHub Pages): reads visited site addresses and TLS details locally; nothing collected, stored remotely or sent anywhere; the only network activity is the optional same-site favicon probe.
- [ ] Listing text explaining Chrome's "started debugging this browser" bar (it can't be hidden) and the install warning that comes with the `debugger` permission.
- [ ] Permission justifications for the dashboard's privacy tab, especially `debugger`: "Chrome provides no other API to read the negotiated TLS key exchange group. Used only to read Network.responseReceived securityDetails; no page content is read or modified; nothing leaves the device."
- [ ] Screenshots (1280×800) of the popup in PQ and non-PQ states.
- [ ] Zip only the extension files (`manifest.json`, `background.js`, `popup.*`, `icons/`, `README.md`), not `tests/` or this file.
- [ ] Bump `version` in `manifest.json` for each upload.

Expect a longer review because of the `debugger` permission. One-time
developer registration fee. Microsoft Edge Add-ons accepts the same package.

## Ideas not yet done

- Options page (whitelist hosts, notify only for sites with forms/logins).
- Per-site history ("this site was PQ last week, now isn't": possible downgrade).
- Firefox port (no `chrome.debugger`; would need a different approach, e.g. `browser.webRequest.getSecurityInfo`, which exposes key exchange details).
