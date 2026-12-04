# PQC Checker

A Chrome extension that shows whether each site you visit uses post-quantum
(ML-KEM) key exchange, and warns you when it doesn't.

- Green **PQ** badge: the connection used a post-quantum hybrid such as X25519MLKEM768.
- Orange **CA** badge: post-quantum, but a CA in the site's certificate chain
  has an ECDSA P-256 key. Chrome plans to stop trusting those certificates
  from March 15, 2027.
- Red **!** badge: classic key exchange only (for example X25519 or P-256).
- **HTTP** badge: not encrypted at all.

Click the icon for details: key exchange group, TLS version, cipher, the
certificate's signature algorithm, the key type of each CA in the
certificate chain, and which other servers the page loaded
from without post-quantum protection.

Full documentation, the permission details and how to send feedback:
https://github.com/enareto/pqc-checker

## Install

1. Keep this folder somewhere permanent (Chrome loads it from there).
2. Open `chrome://extensions` and turn on **Developer mode** (top right).
3. Click **Load unpacked** and choose this folder: `extension/` in a git
   clone, or `pqc-checker/` from a release zip.

## Update

Unpacked extensions don't update themselves. Replace this folder (or
`git pull`), then click the reload icon on PQC Checker's card in
`chrome://extensions`.

## Things to know

- Chrome doesn't give extensions TLS details directly, so this uses the
  `debugger` permission. Chrome will show a bar saying
  "PQC Checker started debugging this browser". That's expected. If you click
  Cancel on it, that tab stops being monitored until you click **Re-check**.
- Nothing leaves your computer: the extension sends nothing anywhere. The
  only request it can trigger is the page re-fetching its own favicon (same
  site, no cookies) when the first result was missed.
- Pages restored from cache show the result from your last visit to that site
  until a fresh connection confirms it. Chrome's own pages (chrome://, the
  Web Store) can't be checked.
- Chrome already offers post-quantum key exchange to every site. A red badge
  means the site's server doesn't support it yet.
