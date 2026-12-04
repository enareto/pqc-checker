"""Regenerate the popup screenshots used in README.md (docs/screenshots/).

Uses the local test servers, with Chromium mapping readable .test names onto
them so the screenshots don't show localhost ports:

    pq-site.test      -> 127.0.0.1:8443 (X25519MLKEM768)
    classic-site.test -> 127.0.0.1:8444 (X25519 only)
    p256-ca-site.test -> 127.0.0.1:8446 (X25519MLKEM768, P-256 intermediate CA)

    (cd tests && go run ./servers) &
    python3 tests/screenshots.py

Same requirements as test_extension.py (Playwright + its Chromium, or CHROME=).
"""
import asyncio
import os
import shutil
import tempfile

from playwright.async_api import async_playwright

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EXT = os.path.join(ROOT, "extension")
OUT = os.path.join(ROOT, "docs", "screenshots")
CHROME = os.environ.get("CHROME")

SHOTS = [
    ("https://pq-site.test/", "popup-pq.png"),
    ("https://classic-site.test/", "popup-classic.png"),
    ("https://p256-ca-site.test/", "popup-p256-ca.png"),
]
RULES = ("MAP pq-site.test:443 127.0.0.1:8443, MAP classic-site.test:443 127.0.0.1:8444, "
         "MAP p256-ca-site.test:443 127.0.0.1:8446")


async def main():
    os.makedirs(OUT, exist_ok=True)
    profile = tempfile.mkdtemp(prefix="pqc-shots-")
    try:
        async with async_playwright() as p:
            ctx = await p.chromium.launch_persistent_context(
                profile, executable_path=CHROME, headless=False,
                args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}",
                      f"--host-resolver-rules={RULES}",
                      "--ignore-certificate-errors", "--no-first-run"])
            sw = ctx.service_workers[0] if ctx.service_workers else await ctx.wait_for_event("serviceworker")
            ext_id = sw.url.split("/")[2]
            # Keep desktop notifications from popping up while capturing.
            await sw.evaluate("() => chrome.storage.local.set({notify: false})")
            await asyncio.sleep(1)

            for url, name in SHOTS:
                site = await ctx.new_page()
                await site.goto(url)
                await asyncio.sleep(2)
                tab_id = await sw.evaluate(
                    "async (u) => (await chrome.tabs.query({})).find(t => t.url === u)?.id", url)
                popup = await ctx.new_page()
                await popup.goto(f"chrome-extension://{ext_id}/popup.html?tabId={tab_id}")
                await popup.wait_for_function("document.getElementById('headline').textContent !== 'Checking…'")
                # The notify setting was switched off above; show the default (on).
                await popup.evaluate("document.getElementById('notify').checked = true")
                # Size the viewport to the popup (340px wide, as in Chrome) and
                # capture the page; element screenshots repeat tiles in headed mode.
                height = await popup.evaluate("Math.ceil(document.body.getBoundingClientRect().height)")
                await popup.set_viewport_size({"width": 340, "height": height})
                await popup.screenshot(path=os.path.join(OUT, name))
                print("wrote", os.path.join("docs", "screenshots", name),
                      await popup.locator("#headline").text_content())
                await popup.close()
                await site.close()
            await ctx.close()
    finally:
        shutil.rmtree(profile, ignore_errors=True)


asyncio.run(main())
