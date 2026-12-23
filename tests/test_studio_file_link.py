#!/usr/bin/env python3
"""Browser test: open file://~/.shortpal/pair.html, click the Studio link, land on /studio.

Needs Playwright + Chromium/Chrome (skipped if unavailable). Server runs in dry-run mode.
Run: python3 tests/test_studio_file_link.py
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent

try:
    from playwright.sync_api import sync_playwright
except Exception:  # pragma: no cover
    sync_playwright = None


def chrome_path():
    for c in ("/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
              "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"):
        if os.path.exists(c):
            return c
    return None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode("utf-8", "replace")


@unittest.skipIf(sync_playwright is None or chrome_path() is None, "Playwright/Chrome not available")
class FileLinkStudioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="shortpal-filelink-")
        cls.home = os.path.join(cls.tmp, "home")
        cls.port = free_port()
        env = dict(os.environ, SHORTPAL_HOME=cls.home, SHORTPAL_PORT=str(cls.port),
                   SHORTPAL_BIND="127.0.0.1", SHORTPAL_DRY_RUN="1")
        cls.proc = subprocess.Popen([sys.executable, str(HERE / "server.py")], env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        cls.base = "http://127.0.0.1:%d" % cls.port
        for _ in range(50):
            try:
                get(cls.base + "/healthz")
                break
            except Exception:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.communicate(timeout=5)
        except Exception:
            cls.proc.kill()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_click_studio_link_from_file_pair_page(self):
        pair = Path(self.home) / "pair.html"
        self.assertTrue(pair.exists())
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=chrome_path())
            ctx = browser.new_context(viewport={"width": 1200, "height": 900})
            page = ctx.new_page()
            errors, responses = [], []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.on("response", lambda r: responses.append((r.url.split("?")[0].replace(self.base, ""), r.status)))
            page.goto(pair.as_uri())
            self.assertTrue(page.locator("a.studio").is_visible())
            with page.expect_navigation():
                page.click("a.studio")
            page.wait_for_load_state("networkidle")
            self.assertEqual(page.url, self.base + "/studio")
            studio_status = [s for (u, s) in responses if u == "/studio"]
            self.assertTrue(studio_status and studio_status[-1] == 200, responses)
            page.wait_for_selector(".item", timeout=10000)
            self.assertGreater(page.locator(".item").count(), 0)
            self.assertIn("Studio", page.title())
            cookies = ctx.cookies(self.base + "/studio")
            dp = [c for c in cookies if c["name"] == "dp_session"]
            self.assertEqual(len(dp), 1)
            self.assertTrue(dp[0]["httpOnly"])
            self.assertEqual(dp[0]["sameSite"], "Lax")
            self.assertEqual(errors, [])
            browser.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
