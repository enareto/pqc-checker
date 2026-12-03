# PQC Checker

A Chrome extension that shows whether each site you visit uses post-quantum
(ML-KEM) key exchange, and warns you when it doesn't.

- Green **PQ** badge: the connection used a post-quantum hybrid such as X25519MLKEM768.
- Red **!** badge: classic key exchange only (for example X25519 or P-256).
- **HTTP** badge: not encrypted at all.

Click the icon for details: key exchange group, TLS version, cipher, the
certificate's signature algorithm, and which other servers the page loaded
from without post-quantum protection.

## Install or update

If you installed an earlier version, remove it on `chrome://extensions` first
(or click the reload icon on its card after replacing the folder).


1. Unzip this folder somewhere permanent.
2. Open `chrome://extensions` and turn on **Developer mode** (top right).
3. Click **Load unpacked** and choose the `pqc-checker` folder.

## Things to know

- Chrome doesn't give extensions TLS details directly, so this uses the
  `debugger` permission. Chrome will show a bar saying
  "PQC Checker started debugging this browser". That's expected. If you click
  Cancel on it, that tab stops being monitored until you click **Re-check**.
- Nothing leaves your computer: the extension makes no network requests.
- Pages restored from cache show the result from your last visit to that site
  until a fresh connection confirms it. Chrome's own pages (chrome://, the
  Web Store) can't be checked.
- Chrome already offers post-quantum key exchange to every site. A red badge
  means the site's server doesn't support it yet.
