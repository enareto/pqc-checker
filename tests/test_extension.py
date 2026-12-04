"""End-to-end test for PQC Checker in a real Chrome.

Needs: the test servers running (cd tests && go run ./servers), Python
Playwright, and a Chromium that accepts --load-extension. By default this uses
Playwright's bundled Chromium; set CHROME to use another build (Chrome for
Testing or Chromium; branded Google Chrome ignores --load-extension).

    pip install playwright && python3 -m playwright install chromium
    python3 tests/test_extension.py
    # On a headless Linux box: xvfb-run -a python3 tests/test_extension.py

Extensions need a headed browser, hence headless=False.
"""
import asyncio
import base64
import os
import shutil
import sys
import tempfile

from playwright.async_api import async_playwright

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
EXT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "extension"))
CHROME = os.environ.get("CHROME")  # None: Playwright's bundled Chromium


async def tab_state(sw, url_prefix):
    tab_id = await sw.evaluate(
        "async (u) => (await chrome.tabs.query({})).find(t => (t.url || '').startsWith(u))?.id", url_prefix)
    st = await sw.evaluate("async (k) => (await chrome.storage.session.get(k))[k]", f"tab:{tab_id}") or {}
    badge = await sw.evaluate("async (id) => chrome.action.getBadgeText({tabId: id})", tab_id)
    main = st.get("main") or {}
    chain = main.get("chain") or {}
    return {"badge": badge, "host": st.get("host"), "group": main.get("keyExchangeGroup"),
            "fromCache": main.get("fromCache", False), "subresources": st.get("subresources") or {},
            "caKeys": [c["key"] for c in chain.get("cas", [])], "missingRoot": chain.get("missingRoot")}


async def main():
    profile = tempfile.mkdtemp(prefix="pqc-profile-")
    try:
        async with async_playwright() as p:
            ctx = await p.chromium.launch_persistent_context(
                profile, executable_path=CHROME, headless=False,
                args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}",
                      "--ignore-certificate-errors", "--no-first-run"])
            sw = ctx.service_workers[0] if ctx.service_workers else await ctx.wait_for_event("serviceworker")
            await asyncio.sleep(1)
            checks = []

            # No artificial delays before navigating: this is how real browsing behaves.
            pg = await ctx.new_page()
            await pg.goto("http://localhost:8080/"); await asyncio.sleep(1.5)
            checks.append(("redirect to another host", await tab_state(sw, "https://127.0.0.1:8443"), "PQ"))

            pg2 = await ctx.new_page()
            await pg2.goto("chrome://newtab/"); await asyncio.sleep(0.5)
            await pg2.goto("https://localhost:8443/?n"); await asyncio.sleep(1.5)
            checks.append(("opened from the New Tab page", await tab_state(sw, "https://localhost:8443/?n"), "PQ"))

            pg3 = await ctx.new_page()
            await pg3.goto("https://localhost:8444/?a"); await asyncio.sleep(1.5)
            checks.append(("new tab, classic site", await tab_state(sw, "https://localhost:8444/?a"), "!"))
            await pg3.goto("https://localhost:8443/?b"); await asyncio.sleep(1.5)
            checks.append(("same tab, next site", await tab_state(sw, "https://localhost:8443/?b"), "PQ"))
            await pg3.go_back(); await asyncio.sleep(1.5)
            checks.append(("back button", await tab_state(sw, "https://localhost:8444/?a"), "!"))

            pg_ca = await ctx.new_page()
            await pg_ca.goto("https://localhost:8446/"); await asyncio.sleep(1.5)
            p256 = await tab_state(sw, "https://localhost:8446/")
            checks.append(("PQ site whose chain has a P-256 CA", p256, "CA"))

            pg4 = await ctx.new_page()
            await pg4.goto("https://localhost:8445/"); await asyncio.sleep(2)
            iframe = await tab_state(sw, "https://localhost:8445/")
            checks.append(("page with classic iframe", iframe, "PQ"))

            await sw.evaluate("async () => { await chrome.storage.local.set({enabled: false}); await detachAll(); }")
            pg5 = await ctx.new_page()
            await pg5.goto("https://localhost:8444/?late"); await asyncio.sleep(1)
            await sw.evaluate("async () => { await chrome.storage.local.set({enabled: true}); await attachAll(); }")
            await asyncio.sleep(3)
            checks.append(("already open when monitoring turned on", await tab_state(sw, "https://localhost:8444/?late"), "!"))

            ok = True
            for name, st, expected in checks:
                passed = st["badge"] == expected
                ok &= passed
                print(("PASS " if passed else "FAIL ") + name, st)
            listed = "127.0.0.1:8444" in iframe["subresources"]
            ok &= listed
            print(("PASS " if listed else "FAIL ") + "classic iframe listed as another server")
            for name, got, want in [
                ("CA keys read from chain (P-384 CA)", checks[0][1]["caKeys"], ["ECDSA P-384", "ECDSA P-384"]),
                ("CA keys read from chain (P-256 CA)", p256["caKeys"], ["ECDSA P-256", "ECDSA P-384"]),
                ("chain ending in a root isn't reported as missing one", p256["missingRoot"], ""),
            ]:
                ok &= got == want
                print(("PASS " if got == want else "FAIL ") + name, got)

            # Key types the test servers don't cover, from fixture certificates.
            for fixture, want in [("rsa2048.der", "RSA 2048"), ("rsa3072.der", "RSA 3072"),
                                  ("ed25519.der", "Ed25519"), ("p521.der", "ECDSA P-521")]:
                with open(os.path.join(FIXTURES, fixture), "rb") as f:
                    b64 = base64.b64encode(f.read()).decode()
                got = await sw.evaluate("(b) => parseCert(b)", b64)
                passed = (got["key"] == want and got["name"].startswith("Fixture")
                          and got["issuer"] == got["name"] and not got["p256"])
                ok &= passed
                print(("PASS " if passed else "FAIL ") + "parse " + fixture, got)
            await ctx.close()
        print("\nALL PASSED" if ok else "\nFAILURES")
        sys.exit(0 if ok else 1)
    finally:
        shutil.rmtree(profile, ignore_errors=True)


asyncio.run(main())
