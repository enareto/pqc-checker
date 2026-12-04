# PQC Checker

A Chrome extension (Manifest V3) that shows, for every site you visit, whether
the TLS connection used a **post-quantum (ML-KEM) key exchange**, and warns you
when it didn't.

> **Status: preview for security practitioners.** This is not on the Chrome
> Web Store. It is shared here so people who can read the code and judge its
> permissions can try it and send feedback. Please read
> [What it needs and why](#what-it-needs-and-why) before installing.

## Why

On Dec 2, 2026 NSA, CISA and ONCD said AI companies had disclosed "recent
discoveries that impact the security of some cryptographic systems currently
in use", and NSA advisory PP-26-4956 urged immediate migration to
post-quantum cryptography. No public break of RSA or ECC has been shown, but
traffic recorded today can be decrypted later if the key exchange is broken
("harvest now, decrypt later"). A post-quantum hybrid key exchange such as
X25519MLKEM768 protects against that. This extension shows which sites
already use one.

On Dec 3, 2026 Google
[announced](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
that from **March 15, 2027** Chrome intends to stop trusting certificate
authority (CA) keys that use ECDSA P-256, and to show a full-page warning on
sites whose certificate chains to one. The extension also flags those sites.

## What it shows

- Green **PQ** badge: the page's connection used a post-quantum hybrid
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, or the
  legacy X25519Kyber768Draft00).
- Orange **CA** badge: post-quantum key exchange, but a CA in the site's
  certificate chain has an ECDSA P-256 key, so Chrome plans to distrust the
  certificate from March 15, 2027.
- Red **!** badge: classic key exchange only (e.g. X25519, P-256). If the
  chain also has a P-256 CA, the badge's tooltip and the popup say so.
- Red **HTTP** badge: not encrypted.

The popup shows the key exchange group, TLS version, cipher, the server's
certificate signature algorithm (P-256 and Ed25519 are marked as flagged by
the NSA advisory; ML-DSA is recognised), each CA in the certificate chain
with its key type (P-256 CAs in red), and other servers the page loaded from
without post-quantum protection, including cross-site iframes. Optional
desktop notifications fire once per site per browser session for sites that
aren't post-quantum or have a P-256 CA.

| Post-quantum site | P-256 CA in the chain | Classic-only site |
| --- | --- | --- |
| ![Popup for a site using X25519MLKEM768: green "Post-quantum protected" header](docs/screenshots/popup-pq.png) | ![Popup for a post-quantum site whose intermediate CA has a P-256 key: orange "Post-quantum, but CA to be distrusted" header with a warning about March 15, 2027](docs/screenshots/popup-p256-ca.png) | ![Popup for a site using only X25519: red "Not post-quantum" header](docs/screenshots/popup-classic.png) |

<sub>Captured against the local test servers (`tests/screenshots.py`), which
use a throwaway test CA. On real sites this shows the actual CAs. As of
Dec 4, 2026, for example, google.com and cloudflare.com chain to Google Trust
Services' P-256 intermediates (WE1/WE2) and get the **CA** badge.</sub>

### What it does not tell you

- **Key exchange only.** A PQ badge means recorded traffic is protected
  against future decryption. It says nothing about whether the certificate
  signature is quantum-safe (almost none are yet), so it doesn't protect
  against active impersonation by a future quantum attacker.
- **Your browser's view only.** It reports what Chrome negotiated with that
  server from your network. A middlebox (corporate TLS inspection, some
  antivirus) changes the result.
- **CA check: only the certificates the server sends.** Chrome gives
  extensions the chain as the server sent it, and most servers don't send
  the root. The popup then lists the root as "not sent by the server, not
  checked". Google says three roots are affected; a site chaining to one of
  them through non-P-256 intermediates would not be flagged.
- **Chrome's plan, as announced.** The CA check follows Google's Dec 3, 2026
  post (P-256 CA keys, from March 15, 2027). Chrome versions, exceptions and
  enterprise roots weren't specified, and the plan may change.
- It can't check Chrome's own pages (`chrome://`, the Web Store).
- Pages restored from the back/forward cache show the last result for that
  site (marked as cached in the popup) until a fresh connection confirms it.

## What it needs and why

Chrome gives extensions no API for TLS details, so this extension uses the
**`debugger`** permission: it attaches the DevTools protocol to each tab and
reads `securityDetails` from `Network.responseReceived` events. That is a
powerful permission, so here is exactly what it is used for:

- **Read:** page and resource URLs (to know which site a result belongs to),
  their TLS details (key exchange group, protocol, cipher, signature
  algorithm), and the page's certificate chain (`Network.getCertificate`,
  public certificates only, parsed locally to find each CA's key type).
  Page content, cookies and form data are not read or modified.
- **One action on the page:** if the page's own response was missed (e.g.
  monitoring attached late), it asks the page to fetch its own
  `/favicon.ico` (same site, no cookies) so a fresh TLS result arrives.
- **Nothing leaves your device.** The extension makes no network requests of
  its own and has no analytics. Results are kept in `chrome.storage.session`
  (cleared when the browser closes); your two settings in `chrome.storage.local`.

Other permissions: `tabs` and `webNavigation` (match results to the page
you're on), `notifications`, `storage`.

All the logic is in [`extension/background.js`](extension/background.js)
(~600 lines, no dependencies, no build step). Reading it before installing is
encouraged.

**Expect a bar saying "PQC Checker started debugging this browser".** Chrome
shows it whenever an extension uses `debugger`, and it can't be hidden. If
you click **Cancel** on it, that tab stops being monitored until you click
**Re-check this page** in the popup. **Monitoring on** in the popup switches
everything off and detaches.

## Install

1. Get the code, either:
   - `git clone https://github.com/enareto/pqc-checker.git`, or
   - download `pqc-checker-vX.Y.Z.zip` from
     [Releases](https://github.com/enareto/pqc-checker/releases) and unzip it
     somewhere permanent. A `.sha256` file is published next to each zip
     (`shasum -a 256 -c pqc-checker-vX.Y.Z.zip.sha256`).
2. Open `chrome://extensions` and turn on **Developer mode** (top right).
3. Click **Load unpacked** and choose the **`extension/`** folder of the
   clone (not the repo root), or the unzipped **`pqc-checker/`** folder.

Works in Chrome, Chromium, Edge and other Chromium-based browsers.

**Managed browsers:** an employer's Chrome policy can block Developer mode or
unpacked extensions. If so, use a personal profile, Chromium, or
[Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/).

## Update

Unpacked extensions never update automatically:

1. `git pull` (or replace the folder with a newer release zip).
2. On `chrome://extensions`, click the reload icon on PQC Checker's card.

The version you're running is shown on that card; please include it in
reports.

## Feedback

- **Wrong result** (a site shown as PQ that isn't, or the reverse): open an
  [issue](https://github.com/enareto/pqc-checker/issues) with the extension
  version, Chrome version and OS, the site URL, what the popup shows, and what
  DevTools → **Security** panel shows for the same page (it lists the key
  exchange group Chrome actually used, which is the ground truth).
- **Bugs** (badge missing, stuck on "Checking…", wrong tab): an issue with
  steps to reproduce. Mention whether the page was opened from a new tab,
  reached by a redirect, or via the back button.
- **General opinions and ideas:** GitHub Discussions.
- **Security problems in the extension itself:** please report privately
  through GitHub's "Report a vulnerability" (Security tab), not a public
  issue. See [SECURITY.md](SECURITY.md) for what counts.

## Development

```
extension/   the extension (this is what you load)
tests/       local TLS test servers (Go) and an end-to-end Playwright test
```

Run the end-to-end test:

```bash
(cd tests && go run ./servers) &      # :8443 PQ, :8444 classic, :8445 iframe page, :8446 P-256 CA, :8080 redirect
pip install playwright && python3 -m playwright install chromium
python3 tests/test_extension.py       # prints PASS/FAIL per check, ends with ALL PASSED
# headless Linux: xvfb-run -a python3 tests/test_extension.py
```

Needs Go 1.24+ (for X25519MLKEM768) and Python 3. The test uses
Playwright's bundled Chromium; set `CHROME=/path/to/chrome` to use another
build. Branded Google Chrome (137+) ignores `--load-extension`, so use Chrome
for Testing or Chromium. `curl https://localhost:8443/` failing with a
handshake error is normal: that server accepts only ML-KEM, which macOS's curl
doesn't support.

The test covers redirects, navigation from the New Tab page, same-tab
navigation, the back button, a classic cross-site iframe, a page already open
when monitoring is switched on, and a post-quantum site whose chain has a
P-256 intermediate CA. It also checks the certificate parser on fixture
certificates in `tests/fixtures/` (RSA 2048/3072, Ed25519, P-521).

To regenerate the README screenshots after changing the popup, run
`python3 tests/screenshots.py` with the test servers up. It writes
`docs/screenshots/popup-pq.png`, `popup-classic.png` and `popup-p256-ca.png`.

## License

[MIT](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
