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
lets a user see which sites protect traffic with a post-quantum hybrid
(so recorded traffic can't be decrypted later).

**Audience for now: security practitioners, not consumers.** It is distributed
only as a GitHub repo (`github.com/enareto/pqc-checker`) that people load
unpacked, evaluate, and send feedback on. No Chrome Web Store listing yet; see
"Distribution" below.

## Files

The loadable extension is the `extension/` folder (point "Load unpacked" there).
Everything else in the repo is development material.

- `extension/manifest.json`: permissions `debugger`, `tabs`, `webNavigation`, `notifications`, `storage`.
- `extension/background.js`: service worker; all detection logic.
- `extension/popup.html` / `extension/popup.js`: details panel for the active tab.
- `extension/icons/`: 16/32/48/128 px PNGs.
- `extension/README.md`: end-user notes shown inside the extension folder.
- `docs/screenshots/`: popup PNGs used by `README.md`. Rerun `tests/screenshots.py` when the popup changes. Element screenshots and `device_scale_factor` produce tiled/repeated images in headed Chromium; size the viewport to the body and take a page screenshot.
- `LICENSE` (MIT) and `extension/LICENSE` (identical copy); `SECURITY.md`.
- `tests/`: local TLS test servers (Go), an end-to-end Playwright test, and `screenshots.py` (regenerates `docs/screenshots/` for the README; maps `pq-site.test` / `classic-site.test` onto the servers with `--host-resolver-rules`). Not part of the extension; never put it inside `extension/`.
- Don't commit build artifacts (zips). Release zips are attached to GitHub Releases instead.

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
(cd tests && go run ./servers) &      # :8443 PQ, :8444 classic, :8445 iframe page, :8080 redirect
pip install playwright && python3 -m playwright install chromium
python3 tests/test_extension.py
# headless Linux: xvfb-run -a python3 tests/test_extension.py
```

`go.mod` is in `tests/`, so run the servers from there (`go run ./tests/servers`
from the root fails). The test loads `extension/` and defaults to Playwright's
bundled Chromium; `CHROME=/path` overrides. Branded Google Chrome (137+)
ignores `--load-extension`. Extensions need a headed browser (use xvfb on
servers). macOS curl can't handshake with :8443 (ML-KEM only); that's expected.
In the Claude Code sandbox, the servers, pip/playwright installs and the test
must run outside the sandbox (Go build cache, port binding, TLS via proxy).
The test covers: redirect to another host, navigation from the New Tab page,
a classic site in a new tab, the next site in the same tab, the back button,
a page with a classic cross-site iframe (must be listed as another server),
and a page already open when monitoring is switched on. All 8 checks must pass.

Manual check: `chrome://extensions` → Developer mode → Load unpacked →
`extension/`, then browse real sites (most large sites and CDNs are PQ already).

## Distribution: GitHub only, for practitioners

Decision (Dec 2026): no Chrome Web Store submission for now. The repo is the
product. Evaluators clone it, load `extension/` unpacked, and report back
through GitHub. Requiring Developer mode + Load unpacked is a deliberate
filter: it selects people who can read the code and judge what a `debugger`
permission means.

How it works for an evaluator:

1. `git clone` (or download a Release zip), Developer mode on, Load unpacked → `extension/`.
2. Update: `git pull` (or new zip), then the reload icon on the extension's card. Unpacked extensions never auto-update.
3. Feedback: GitHub Issues (bugs, wrong classifications) and Discussions (general opinions).

To-do before inviting people:

- [x] Fix `tests/test_extension.py`: `EXT` now points at `extension/` (8/8 pass, Dec 3 2026).
- [x] Root `README.md` for practitioners: what it detects and what it can't, threat model (harvest-now-decrypt-later; key exchange only, not certificate signatures), why `debugger` is needed and what is read, install/update steps above, the "started debugging this browser" bar, privacy (nothing leaves the device; only the same-site favicon probe), how to give feedback. Keep `extension/README.md` short and point to it.
- [x] Update `extension/README.md` install steps.
- [x] `LICENSE` (MIT) and `SECURITY.md` (private reporting via GitHub security advisories). `extension/LICENSE` is a copy so the release zip carries it; the release workflow fails if they differ.
- [ ] Enable on GitHub: private vulnerability reporting (Settings → Security), Discussions.
- [ ] Issue templates (`.github/ISSUE_TEMPLATE/`): "Wrong result" asking for extension version, Chrome version + OS, site URL, what the popup shows, and what DevTools → Security panel shows for the same page (ground truth for the key exchange group); plus a general bug template.
- [x] Releases: `.github/workflows/release.yml` (see "Releasing" below).
- [ ] CI: GitHub Action running the Go servers + Playwright test under xvfb with Chrome for Testing, so evaluators can see the 8 checks pass.
- [ ] Optional: pin the extension ID with a `"key"` in `manifest.json` so every evaluator gets the same ID (unpacked IDs otherwise depend on the folder path).

### Releasing

1. Bump `version` in `extension/manifest.json`, commit, push to `main`.
2. `git tag vX.Y.Z && git push origin vX.Y.Z` (tag must equal the manifest version; `vX.Y.Z-rc1` makes a pre-release).
3. `.github/workflows/release.yml` checks the version, builds
   `pqc-checker-vX.Y.Z.zip` from the tagged `extension/` tree with
   `git archive` (unzips to a `pqc-checker/` folder; dates come from the commit,
   so the same tag gives the same zip), adds a `.sha256` file, and creates the
   GitHub Release with auto-generated notes. To redo a failed release, delete the
   release and tag on GitHub, fix, and push the tag again.

Keep the `?tabId=` test hook in `popup.js` (`currentTab()`); it's harmless
for this audience and used by automated screenshots.

Caveat to state in the README: managed (enterprise) Chrome can block
Developer mode / unpacked extensions by policy, so some evaluators may need a
personal profile or Chromium / Chrome for Testing.

### Later: Chrome Web Store (deferred)

If feedback justifies wider release, a middle step is a Web Store listing with
visibility **Unlisted** or **Private** (trusted testers / a Google Group),
which gives auto-updates without public discovery. A store submission needs:
removing the `?tabId=` test hook, a privacy policy page (e.g. GitHub Pages),
listing text explaining the debugging bar and the `debugger` install warning,
a `debugger` permission justification ("Chrome provides no other API to read
the negotiated TLS key exchange group. Used only to read
Network.responseReceived securityDetails; no page content is read or
modified; nothing leaves the device."), 1280×800 screenshots of PQ and non-PQ
states, a zip of `extension/` only, and a `version` bump per upload. Expect a
longer review because of `debugger`; one-time developer fee. Edge Add-ons
accepts the same package.

## Ideas not yet done

- Options page (whitelist hosts, notify only for sites with forms/logins).
- Per-site history ("this site was PQ last week, now isn't": possible downgrade).
- Firefox port (no `chrome.debugger`; would need a different approach, e.g. `browser.webRequest.getSecurityInfo`, which exposes key exchange details).
