#!/usr/bin/env python3
"""Automated tests for ShortPal v1. Run: python3 tests/test_panel.py"""
import json
import re
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import server  # noqa: E402

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


IS_WIN = os.name == "nt"
OPEN_LINK, OPEN_APP = ("startfile", "open_app") if IS_WIN else ("open", "open")


def file_mode(path, expected):
    """Permission bits; Windows has none, so only the file's existence is checked there."""
    mode = stat.S_IMODE(os.stat(path).st_mode)
    return expected if IS_WIN else mode


def server_log():
    """A file, not a pipe: an unread pipe fills up (4 KB on Windows) and then blocks the server."""
    return tempfile.TemporaryFile()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def req(method, url, body=None, headers=None):
    data = None
    h = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with OPENER.open(r, timeout=30) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        with e:
            return e.code, dict(e.headers), e.read()


class PanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="shortpal-test-")
        cls.home = os.path.join(cls.tmp, "home")
        cls.port = free_port()
        env = dict(os.environ, SHORTPAL_HOME=cls.home, SHORTPAL_PORT=str(cls.port),
                   SHORTPAL_BIND="127.0.0.1", SHORTPAL_APPROVAL_TIMEOUT="120",
                   SHORTPAL_DRY_RUN="1")
        cls.panel_dir = os.path.join(cls.tmp, "panel")
        shutil.copytree(HERE, cls.panel_dir, ignore=shutil.ignore_patterns(".venv-test", "__pycache__", "pair.html", "*.tar.gz"))
        cls.log = server_log()
        cls.proc = subprocess.Popen([sys.executable, os.path.join(cls.panel_dir, "server.py")], env=env,
                                    stdout=cls.log, stderr=subprocess.STDOUT)
        cls.base = "http://127.0.0.1:%d" % cls.port
        for _ in range(50):
            try:
                req("GET", cls.base + "/healthz")
                break
            except Exception:
                time.sleep(0.1)
        with open(os.path.join(cls.home, "token")) as f:
            cls.token = f.read().strip()
        cls.auth = {"Authorization": "Bearer " + cls.token}

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(5)
        except Exception:
            cls.proc.kill()
        cls.log.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # --- token file
    def test_token_file(self):
        p = os.path.join(self.home, "token")
        self.assertEqual(len(self.token), 64)
        self.assertEqual(file_mode(p, 0o600), 0o600)
        self.assertEqual(file_mode(self.home, 0o700), 0o700)

    def test_pair_file_local_only(self):
        p = os.path.join(self.home, "pair.html")
        self.assertTrue(os.path.exists(p))
        self.assertEqual(file_mode(p, 0o600), 0o600)
        with open(p, encoding="utf-8") as f:
            s = f.read()
        self.assertIn("/pair?token=", s)
        self.assertIn("<svg", s.lower() or s)
        self.assertNotIn("https://", s.replace("http://www.opensource.org", "").replace("http://www.d-project.com", "").replace("http://www.denso-wave.com", ""))

    # --- auth
    def test_unauth_api_401_from_loopback(self):
        for path in ("/api/stats", "/api/status", "/api/approvals", "/events"):
            code, _, body = req("GET", self.base + path)
            self.assertEqual(code, 401, path)
            self.assertNotIn(b"cpu", body)
        for path in ("/api/hooks/approval", "/api/hooks/event", "/api/approvals/abcdef12/decision"):
            code, _, _ = req("POST", self.base + path, {"decision": "allow"})
            self.assertEqual(code, 401, path)

    def test_wrong_token_401(self):
        code, _, _ = req("GET", self.base + "/api/stats", headers={"Authorization": "Bearer " + "0" * 64})
        self.assertEqual(code, 401)
        code, _, _ = req("GET", self.base + "/api/stats", headers={"Cookie": "dp_session=" + "0" * 64})
        self.assertEqual(code, 401)
        code, _, _ = req("GET", self.base + "/api/stats", headers={"Cookie": "dp_session=" + self.token})
        self.assertEqual(code, 401)  # raw token is not a valid session value

    def test_locked_root(self):
        code, _, body = req("GET", self.base + "/")
        self.assertEqual(code, 200)
        self.assertIn(b"Panel locked", body)
        self.assertIn(b"pair.html", body)
        self.assertIn(b"/pair-code", body)
        self.assertNotIn(b"approvals", body)
        self.assertNotIn(self.token.encode(), body)
        code, _, body_he = req("GET", self.base + "/", headers={"Accept-Language": "he-IL,he;q=0.9"})
        self.assertEqual(code, 200)
        self.assertIn("הפאנל נעול".encode(), body_he)
        self.assertIn("קוד צימוד".encode(), body_he)

    def test_pairing_flow(self):
        code, _, _ = req("GET", self.base + "/pair?token=wrong")
        self.assertEqual(code, 401)
        # no redirect follow
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            resp = opener.open(self.base + "/pair?token=" + self.token, timeout=10)
            code, hdrs = resp.status, dict(resp.headers)
        except urllib.error.HTTPError as e:
            code, hdrs = e.code, dict(e.headers)
            e.close()
        self.assertEqual(code, 303)
        self.assertEqual(hdrs.get("Location"), "/")
        sc = hdrs.get("Set-Cookie", "")
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Lax", sc)
        self.assertNotIn(self.token, sc)
        cookie = sc.split(";")[0]
        code, _, body = req("GET", self.base + "/", headers={"Cookie": cookie})
        self.assertEqual(code, 200)
        self.assertIn(b"ShortPal", body)
        self.assertIn(b"approvals", body)
        with open(os.path.join(self.home, "pair.html"), encoding="utf-8") as f:
            pair_html = f.read()
        m = re.search(r'id="pairCode">([A-Z2-9]{8})<', pair_html)
        self.assertTrue(m, "pairing page should show an 8-character Home Screen code")
        pair_code = m.group(1)
        self.assertNotIn(self.token, pair_code)
        bad = urllib.request.Request(self.base + "/pair-code", data=b"code=WRONGCOD", method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        try:
            OPENER.open(bad, timeout=10)
            self.fail("wrong pairing code should fail")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 401)
            e.close()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            resp = opener.open(urllib.request.Request(
                self.base + "/pair-code", data=("code=" + pair_code).encode(), method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"}), timeout=10)
            code, hdrs = resp.status, dict(resp.headers)
        except urllib.error.HTTPError as e:
            code, hdrs = e.code, dict(e.headers)
            e.close()
        self.assertEqual(code, 303)
        pwa_cookie = hdrs.get("Set-Cookie", "").split(";")[0]
        code, _, body = req("GET", self.base + "/", headers={"Cookie": pwa_cookie})
        self.assertEqual(code, 200)
        self.assertIn(b"approvals", body)
        for path in ("/api/stats", "/api/status", "/api/approvals"):
            code, _, _ = req("GET", self.base + path, headers={"Cookie": cookie})
            self.assertEqual(code, 200, path)
        self.cookie = cookie

    def test_bearer_ok_and_stats_shape(self):
        code, _, body = req("GET", self.base + "/api/stats", headers=self.auth)
        self.assertEqual(code, 200)
        s = json.loads(body)
        for k in ("cpu", "ram", "battery", "disk", "uptime_seconds"):
            self.assertIn(k, s)
        self.assertIsNotNone(s["ram"])
        self.assertIsNotNone(s["disk"])

    def _hook_approval(self, command, wait, result):
        env = dict(os.environ, SHORTPAL_HOME=self.home, SHORTPAL_PORT=str(self.port),
                   SHORTPAL_APPROVAL_TIMEOUT=str(wait))
        hook = {"session_id": "sess-test-1234", "hook_event_name": "PermissionRequest", "tool_name": "Bash",
                "tool_input": {"command": command, "description": "test"}, "cwd": "/tmp"}
        p = subprocess.run([sys.executable, os.path.join(self.panel_dir, "claude-hook.py"), "approval"],
                           input=json.dumps(hook), capture_output=True, text=True, env=env, timeout=wait + 20)
        result.append((p.returncode, p.stdout))

    def _wait_pending(self, command):
        for _ in range(100):
            code, _, body = req("GET", self.base + "/api/approvals", headers=self.auth)
            for a in json.loads(body)["pending"]:
                if a["summary"] == command:
                    return a
            time.sleep(0.1)
        self.fail("approval did not appear")

    def test_allow_roundtrip(self):
        res = []
        t = threading.Thread(target=self._hook_approval, args=("echo allow-test", 120, res))
        t.start()
        a = self._wait_pending("echo allow-test")
        self.assertEqual(a["tool_name"], "Bash")
        self.assertGreater(a["remaining"], 100)
        code, _, body = req("GET", self.base + "/api/status", headers=self.auth)
        self.assertEqual(json.loads(body)["state"], "waiting")
        # decision requires auth
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"], {"decision": "allow"})
        self.assertEqual(code, 401)
        code, _, body = req("POST", self.base + "/api/approvals/%s/decision" % a["id"], {"decision": "allow"}, headers=self.auth)
        self.assertEqual(code, 200)
        t.join(10)
        self.assertEqual(len(res), 1)
        rc, out = res[0]
        self.assertEqual(rc, 0)
        j = json.loads(out)
        self.assertEqual(j["hookSpecificOutput"]["hookEventName"], "PermissionRequest")
        self.assertEqual(j["hookSpecificOutput"]["decision"]["behavior"], "allow")
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"], {"decision": "deny"}, headers=self.auth)
        self.assertEqual(code, 409)

    def test_deny_roundtrip_via_cookie(self):
        # decide from the phone: cookie auth, same-origin
        self.test_pairing_flow()
        res = []
        t = threading.Thread(target=self._hook_approval, args=("rm -rf /tmp/deny-test", 120, res))
        t.start()
        a = self._wait_pending("rm -rf /tmp/deny-test")
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"], {"decision": "deny"},
                         headers={"Cookie": self.cookie, "Origin": self.base})
        self.assertEqual(code, 200)
        t.join(10)
        j = json.loads(res[0][1])
        self.assertEqual(j["hookSpecificOutput"]["decision"]["behavior"], "deny")

    def test_cross_origin_decision_blocked(self):
        self.test_pairing_flow()
        res = []
        t = threading.Thread(target=self._hook_approval, args=("echo csrf-test", 6, res))
        t.start()
        a = self._wait_pending("echo csrf-test")
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"], {"decision": "allow"},
                         headers={"Cookie": self.cookie, "Origin": "http://evil.example"})
        self.assertEqual(code, 403)
        t.join(15)
        self.assertEqual(res[0][0], 0)
        self.assertEqual(res[0][1].strip(), "")  # timeout -> no decision -> terminal prompt

    def test_cookie_decision_without_origin_blocked(self):
        self.test_pairing_flow()
        res = []
        t = threading.Thread(target=self._hook_approval, args=("echo no-origin-test", 6, res))
        t.start()
        a = self._wait_pending("echo no-origin-test")
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"], {"decision": "allow"},
                         headers={"Cookie": self.cookie})
        self.assertEqual(code, 403)
        t.join(15)
        self.assertEqual(res[0][1].strip(), "")

    def test_timeout_falls_back(self):
        res = []
        t = threading.Thread(target=self._hook_approval, args=("echo timeout-test", 5, res))
        t.start()
        t.join(20)
        self.assertEqual(res[0], (0, ""))

    def test_closed_hook_removes_approval(self):
        env = dict(os.environ, SHORTPAL_HOME=self.home, SHORTPAL_PORT=str(self.port), SHORTPAL_APPROVAL_TIMEOUT="120")
        p = subprocess.Popen([sys.executable, os.path.join(self.panel_dir, "claude-hook.py"), "approval"],
                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, env=env)
        p.stdin.write(json.dumps({"tool_name": "Bash", "tool_input": {"command": "echo closed-test"}}).encode())
        p.stdin.close()
        a = self._wait_pending("echo closed-test")
        p.kill()
        p.wait(10)
        deadline = time.time() + 5
        while time.time() < deadline:
            _, _, body = req("GET", self.base + "/api/approvals", headers=self.auth)
            if a["id"] not in [x["id"] for x in json.loads(body)["pending"]]:
                break
            time.sleep(0.2)
        else:
            self.fail("approval stayed after its hook was closed")
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"], {"decision": "allow"}, headers=self.auth)
        self.assertEqual(code, 409)

    def test_long_command_up_to_8000_allowed(self):
        cmd = "echo " + ("a" * 1200)
        res = []
        t = threading.Thread(target=self._hook_approval, args=(cmd, 120, res))
        t.start()
        a = self._wait_pending(cmd)
        self.assertFalse(a["truncated"])
        self.assertEqual(a["summary"], cmd)
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"],
                         {"decision": "allow"}, headers=self.auth)
        self.assertEqual(code, 200)
        t.join(10)
        self.assertEqual(res[0][0], 0)
        self.assertEqual(json.loads(res[0][1])["hookSpecificOutput"]["decision"]["behavior"], "allow")

    def test_truncated_command_blocks_allow_and_allows_deny(self):
        cmd = "echo " + ("b" * 9000)
        res = []
        t = threading.Thread(target=self._hook_approval, args=(cmd, 120, res))
        t.start()
        a = self._wait_pending(cmd[:7999] + "…")
        self.assertTrue(a["truncated"])
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"],
                         {"decision": "allow"}, headers=self.auth)
        self.assertEqual(code, 409)
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"],
                         {"decision": "deny"}, headers=self.auth)
        self.assertEqual(code, 200)
        t.join(10)
        self.assertEqual(res[0][0], 0)
        self.assertEqual(json.loads(res[0][1])["hookSpecificOutput"]["decision"]["behavior"], "deny")

    def test_truncated_command_terminal_releases_hook(self):
        cmd = "echo " + ("c" * 9000)
        res = []
        t = threading.Thread(target=self._hook_approval, args=(cmd, 120, res))
        t.start()
        a = self._wait_pending(cmd[:7999] + "…")
        self.assertTrue(a["truncated"])
        code, _, _ = req("POST", self.base + "/api/approvals/%s/decision" % a["id"],
                         {"decision": "terminal"}, headers=self.auth)
        self.assertEqual(code, 200)
        t.join(10)
        self.assertEqual(res[0], (0, ""))

    def test_hook_when_server_offline(self):
        env = dict(os.environ, SHORTPAL_HOME=self.home, SHORTPAL_PORT=str(free_port()))
        hook = {"hook_event_name": "PermissionRequest", "tool_name": "Bash", "tool_input": {"command": "ls"}}
        p = subprocess.run([sys.executable, os.path.join(self.panel_dir, "claude-hook.py"), "approval"],
                           input=json.dumps(hook), capture_output=True, text=True, env=env, timeout=15)
        self.assertEqual((p.returncode, p.stdout), (0, ""))

    def test_oversized_body_closes_connection(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
            s.sendall(("POST /api/hooks/event HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\n"
                       "Content-Length: 300000\r\n\r\nGET /healthz HTTP/1.1\r\n\r\n" % self.token).encode())
            got = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    got += chunk
            except ConnectionError:
                pass
        self.assertEqual(got.count(b"HTTP/1.1 "), 1)

    def test_status_events(self):
        env = dict(os.environ, SHORTPAL_HOME=self.home, SHORTPAL_PORT=str(self.port))
        for hook in ({"hook_event_name": "UserPromptSubmit", "prompt": "build it", "session_id": "s1"},
                     {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls -la"}, "session_id": "s1"},
                     {"hook_event_name": "Notification", "message": "Claude needs your permission", "session_id": "s1"}):
            p = subprocess.run([sys.executable, os.path.join(self.panel_dir, "claude-hook.py"), "event"],
                               input=json.dumps(hook), capture_output=True, text=True, env=env, timeout=10)
            self.assertEqual(p.returncode, 0)
        code, _, body = req("GET", self.base + "/api/status", headers=self.auth)
        st = json.loads(body)
        kinds = [e["kind"] for e in st["events"]]
        for k in ("UserPromptSubmit", "PostToolUse", "Notification"):
            self.assertIn(k, kinds)
        self.assertEqual(st["state"], "active")

    def test_sse(self):
        r = urllib.request.Request(self.base + "/events", headers=self.auth)
        with OPENER.open(r, timeout=10) as resp:
            self.assertEqual(resp.headers.get("Content-Type").split(";")[0], "text/event-stream")
            got = b""
            deadline = time.time() + 8
            while time.time() < deadline and not (b"event: status" in got and b"event: stats" in got):
                got += resp.readline()
        self.assertIn(b"event: status", got)
        self.assertIn(b"event: stats", got)

    def test_no_arbitrary_endpoints(self):
        for path in ("/api/exec", "/api/shortcuts/test", "/api/settings", "/api/run"):
            code, _, _ = req("POST", self.base + path, {"cmd": "id"}, headers=self.auth)
            self.assertEqual(code, 404, path)

    def test_logs_do_not_contain_token(self):
        req("GET", self.base + "/pair?token=" + self.token)
        time.sleep(0.3)
        # server stderr is captured by the pipe; read what is available without blocking
        self.proc.terminate()
        self.proc.wait(5)
        self.log.seek(0)
        text = self.log.read().decode("utf-8", "replace")
        self.assertIn("/pair", text)
        self.assertNotIn(self.token, text)
        # restart for any later tests
        env = dict(os.environ, SHORTPAL_HOME=self.home, SHORTPAL_PORT=str(self.port), SHORTPAL_BIND="127.0.0.1",
                                           SHORTPAL_DRY_RUN="1")
        self.log.close()
        type(self).log = server_log()
        type(self).proc = subprocess.Popen([sys.executable, os.path.join(self.panel_dir, "server.py")], env=env,
                                           stdout=type(self).log, stderr=subprocess.STDOUT)
        for _ in range(50):
            try:
                req("GET", self.base + "/healthz")
                break
            except Exception:
                time.sleep(0.1)


class PageTests(unittest.TestCase):
    """Static checks on the two web pages; no browser needed."""

    def page(self, name):
        with open(os.path.join(HERE, "public", name), encoding="utf-8") as f:
            return f.read()

    def i18n_keys(self, html):
        he = html.split("var I18N = IS_HE ? {", 1)[1].split("\n  } : {", 1)
        en = he[1].split("\n  };", 1)[0]
        key = re.compile(r"(?:^\s*|,\s*)([A-Za-z_]\w*):'", re.M)
        return set(key.findall(he[0])), set(key.findall(en))

    def test_pages_load_nothing_external_and_skip_color_mix(self):
        for name in ("index.html", "studio.html"):
            html = self.page(name)
            self.assertNotRegex(html, r'(src|href)="https?://', name)
            # Safari before 16.2 (iOS 15 devices) drops any declaration that uses color-mix()
            self.assertNotIn("color-mix(", html, name)

    def test_hebrew_and_english_strings_match(self):
        for name in ("index.html", "studio.html"):
            he, en = self.i18n_keys(self.page(name))
            self.assertTrue(en, name)
            self.assertEqual(sorted(he ^ en), [], name)

    def test_chili_signature(self):
        for name in ("index.html", "studio.html"):
            self.assertIn("<!-- made with 🌶️ -->", self.page(name), name)
        cli = os.path.join(HERE, "bin", "shortpal")
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        p = subprocess.run([sys.executable, cli, "pepper"], capture_output=True, text=True, encoding="utf-8", env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("made with 🌶️", p.stdout)
        p = subprocess.run([sys.executable, cli, "--help"], capture_output=True, text=True, encoding="utf-8", env=env)
        self.assertNotIn("pepper", p.stdout)

    def test_panel_has_both_layouts(self):
        html = self.page("index.html")
        for needle in ('id="modeRemote"', 'id="modeDash"', 'id="mini"', 'id="statsSec"', "mode-remote", "mode-dash"):
            self.assertIn(needle, html)


class ParserTests(unittest.TestCase):
    def test_top_cpu(self):
        txt = """Processes: 600 total
CPU usage: 5.0% user, 3.0% sys, 92.0% idle
CPU usage: 12.34% user, 5.67% sys, 81.98% idle
"""
        self.assertEqual(server.parse_top_cpu(txt), 18.0)
        self.assertIsNone(server.parse_top_cpu("nothing"))

    def test_vm_stat(self):
        txt = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               10000.
Pages active:                            200000.
Pages inactive:                          150000.
Pages speculative:                         5000.
Pages wired down:                        120000.
Pages purgeable:                          20000.
Anonymous pages:                         300000.
Pages occupied by compressor:             80000.
"""
        total = 24 * 1024 ** 3
        r = server.parse_vm_stat(txt, total)
        self.assertEqual(r["used"], (300000 - 20000 + 120000 + 80000) * 16384)
        self.assertEqual(r["total"], total)

    def test_pmset(self):
        a = server.parse_pmset_batt("Now drawing from 'AC Power'\n -InternalBattery-0 (id=123)\t87%; charging; 1:23 remaining present: true\n")
        self.assertEqual((a["percent"], a["state"], a["on_ac"]), (87, "charging", True))
        b = server.parse_pmset_batt("Now drawing from 'Battery Power'\n -InternalBattery-0 (id=123)\t64%; discharging; 4:10 remaining present: true\n")
        self.assertEqual((b["percent"], b["state"], b["on_ac"], b["remaining"]), (64, "discharging", False, "4:10"))
        c = server.parse_pmset_batt("Now drawing from 'AC Power'\n -InternalBattery-0 (id=123)\t100%; charged; 0:00 remaining present: true\n")
        self.assertEqual(c["state"], "charged")
        self.assertIsNone(server.parse_pmset_batt("Now drawing from 'AC Power'\n"))

    def test_df(self):
        txt = """Filesystem     1024-blocks      Used Available Capacity iused ifree %iused  Mounted on
/dev/disk3s5     971350180 412345678 500000000    46%  1234  5678   18%   /System/Volumes/Data
"""
        r = server.parse_df(txt)
        self.assertEqual(r["free"], 500000000 * 1024)
        self.assertEqual(r["total"], 971350180 * 1024)


class ApprovalPreviewTests(unittest.TestCase):
    def test_extra_bash_fields_are_shown(self):
        _, detail, _ = server.summarize_tool("Bash", {"command": "ls", "description": "list",
                                                      "dangerouslyDisableSandbox": True})
        self.assertIn("dangerouslyDisableSandbox: true", detail)
        self.assertIn("list", detail)
        _, detail, _ = server.summarize_tool("Edit", {"file_path": "/a", "old_string": "x", "new_string": "y",
                                                      "replace_all": True})
        self.assertIn("replace_all: true", detail)
        self.assertIn("- x\n+ y", detail)

    def test_hidden_characters_are_revealed(self):
        summary, _, _ = server.summarize_tool("Bash", {"command": "echo \u202egnp.exe\u200b\x1b[0m"})
        self.assertEqual(summary, "echo [U+202E]gnp.exe[U+200B][U+001B][0m")
        for ok in ("שלום\tworld\nline", "a\r\nb", "👩\u200d💻"):
            self.assertEqual(server.reveal_hidden(ok), ok)


class StatsCacheTests(unittest.TestCase):
    def test_slow_collection_does_not_block_the_stream(self):
        original = server.collect_stats
        server.collect_stats = lambda: time.sleep(0.5) or {"collected_at": 1}
        try:
            cache = server.StatsCache()
            t0 = time.time()
            self.assertIsNone(cache.get(wait=False))
            self.assertLess(time.time() - t0, 0.3)
            self.assertEqual(cache.get(), {"collected_at": 1})
            cache.at = time.time() - 5  # a little old: returned at once while a refresh runs
            t0 = time.time()
            self.assertEqual(cache.get(), {"collected_at": 1})
            self.assertLess(time.time() - t0, 0.3)
        finally:
            server.collect_stats = original


class InstallerTests(unittest.TestCase):
    def test_installer_dry_run_apply_remove(self):
        tmp = tempfile.mkdtemp()
        try:
            sp = os.path.join(tmp, "settings.json")
            original = {"model": "x", "env": {"SECRET": "do-not-print"},
                        "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "existing-stop.sh"}]}]}}
            with open(sp, "w") as f:
                json.dump(original, f)
            env = dict(os.environ, CLAUDE_SETTINGS=sp)
            inst = os.path.join(HERE, "install-claude-hooks.py")
            p = subprocess.run([sys.executable, inst], capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertNotIn("do-not-print", p.stdout)
            with open(sp) as f:
                self.assertEqual(json.load(f), original)  # dry run changed nothing
            p = subprocess.run([sys.executable, inst, "--apply"], capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(sp) as f:
                d = json.load(f)
            self.assertEqual(d["env"], original["env"])
            self.assertEqual(d["hooks"]["Stop"][0]["hooks"][0]["command"], "existing-stop.sh")
            self.assertEqual(len(d["hooks"]["Stop"]), 2)
            pr = d["hooks"]["PermissionRequest"][0]
            self.assertEqual(pr["hooks"][0]["timeout"], 150)
            self.assertTrue(pr["hooks"][0]["command"].endswith("approval"))
            self.assertTrue([x for x in os.listdir(tmp) if ".shortpal-backup-" in x])
            # idempotent
            subprocess.run([sys.executable, inst, "--apply"], capture_output=True, text=True, env=env)
            with open(sp) as f:
                self.assertEqual(len(json.load(f)["hooks"]["Stop"]), 2)
            subprocess.run([sys.executable, inst, "--remove", "--apply"], capture_output=True, text=True, env=env)
            with open(sp) as f:
                self.assertEqual(json.load(f), original)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


    @unittest.skipIf(IS_WIN, "POSIX command format")
    def test_installer_passes_panel_env_to_hook(self):
        tmp = tempfile.mkdtemp()
        try:
            sp = os.path.join(tmp, "settings.json")
            env = dict(os.environ, CLAUDE_SETTINGS=sp, SHORTPAL_PORT="8790",
                       SHORTPAL_HOME=os.path.join(tmp, "my home"), SHORTPAL_APPROVAL_TIMEOUT="300")
            p = subprocess.run([sys.executable, os.path.join(HERE, "install-claude-hooks.py"), "--apply"],
                               capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(sp) as f:
                h = json.load(f)["hooks"]["PermissionRequest"][0]["hooks"][0]
            self.assertIn("SHORTPAL_PORT=8790", h["command"])
            self.assertIn("SHORTPAL_HOME='%s'" % os.path.join(tmp, "my home"), h["command"])
            self.assertIn("SHORTPAL_APPROVAL_TIMEOUT=300", h["command"])
            self.assertEqual(h["timeout"], 330)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_home_falls_back_to_pre_rename_folder(self):
        tmp = tempfile.mkdtemp()
        try:
            env = {k: v for k, v in os.environ.items() if k != "SHORTPAL_HOME"}
            env["HOME"] = env["USERPROFILE"] = tmp
            probes = (("server.py", "HOME"), ("claude-hook.py", "HOME"))
            def homes():
                out = []
                for mod, var in probes:
                    code = "import runpy,sys; sys.argv=['x']; print(runpy.run_path(%r, run_name='probe')[%r])" % (
                        os.path.join(HERE, mod), var)
                    out.append(subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                                              env=env, check=True).stdout.strip())
                cli = subprocess.run([sys.executable, "-c", "import runpy,sys; sys.argv=['x']; "
                                      "print(runpy.run_path(%r, run_name='probe')['DATA'])" % os.path.join(HERE, "bin", "shortpal")],
                                     capture_output=True, text=True, env=env, check=True)
                out.append(cli.stdout.strip())
                return out
            self.assertEqual(homes(), [os.path.join(tmp, ".shortpal")] * 3)
            os.mkdir(os.path.join(tmp, ".desk-panel"))
            self.assertEqual(homes(), [os.path.join(tmp, ".desk-panel")] * 3)
            os.mkdir(os.path.join(tmp, ".shortpal"))
            self.assertEqual(homes(), [os.path.join(tmp, ".shortpal")] * 3)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)



class PlatformTests(unittest.TestCase):
    def test_windows_commands_are_fixed_pairs(self):
        build = server.build_windows_command
        self.assertEqual(build({"action": "open_app", "app": "Notepad"}), ["open_app", "Notepad"])
        self.assertEqual(build({"action": "open_url", "url": "https://claude.ai"}), ["startfile", "https://claude.ai"])
        self.assertEqual(build({"action": "mailto", "email": "a@b.co"}), ["startfile", "mailto:a@b.co"])
        self.assertEqual(build({"action": "volume_up"}), ["keys", "volume_up"])
        self.assertIsNone(build({"action": "shell", "command": "id"}))
        for a in server.ALLOWED_ACTIONS:
            self.assertEqual(len(build({"action": a, "app": "x", "url": "https://x", "phone": "1234567", "email": "a@b.co"})), 2, a)

    def test_versions_match(self):
        with open(os.path.join(HERE, "package.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["version"], server.VERSION)
        p = subprocess.run([sys.executable, os.path.join(HERE, "bin", "shortpal"), "--version"], capture_output=True, text=True)
        self.assertEqual(p.stdout.strip(), server.VERSION)

    def test_cli_start_status_stop(self):
        tmp = tempfile.mkdtemp(prefix="shortpal-cli-")
        env = dict(os.environ, SHORTPAL_HOME=os.path.join(tmp, "h"), SHORTPAL_PORT=str(free_port()),
                   SHORTPAL_BIND="127.0.0.1", SHORTPAL_DRY_RUN="1")

        def cli(*args):
            # output goes to a file: on Windows the background server would hold a pipe open
            with tempfile.TemporaryFile() as out:
                rc = subprocess.call([sys.executable, os.path.join(HERE, "bin", "shortpal")] + list(args),
                                     stdout=out, stderr=out, env=env, timeout=60)
                out.seek(0)
                return rc, out.read().decode("utf-8", "replace")
        try:
            rc, text = cli("start")
            self.assertEqual(rc, 0, text)
            self.assertEqual(cli("status")[0], 0)
            self.assertIn("already running", cli("start")[1])
            rc, text = cli("stop")
            self.assertEqual(rc, 0, text)
            self.assertEqual(cli("status")[0], 3)
        finally:
            cli("stop")
            shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipUnless(IS_WIN, "Windows only")
class WindowsTests(unittest.TestCase):
    def test_stats(self):
        s = server.collect_stats()
        self.assertGreater(s["ram"]["total"], s["ram"]["used"])
        self.assertGreater(s["disk"]["total"], 0)
        self.assertGreater(s["uptime_seconds"], 0)
        time.sleep(0.5)
        self.assertTrue(0 <= server.winplat.cpu() <= 100)

    def test_power(self):
        p = server.winplat.parse_power
        self.assertIsNone(p(1, 128, 255, 0xFFFFFFFF))
        self.assertEqual(p(1, 8, 50, 0xFFFFFFFF)["state"], "charging")
        self.assertEqual(p(0, 0, 50, 3900), {"percent": 50, "state": "discharging", "on_ac": False, "remaining": "1:05"})

    def test_apps_and_processes(self):
        self.assertTrue(server.winplat.start_apps(), "Get-StartApps returned nothing")
        self.assertIsNotNone(server.winplat._app_target("Notepad"))
        self.assertIsNone(server.winplat._app_target("no such app 123"))
        self.assertIn("py", os.path.basename(server.winplat.process_image(os.getpid())).lower())

    def test_hook_command_runs(self):
        tmp = tempfile.mkdtemp(prefix="shortpal hook ")
        try:
            sp = os.path.join(tmp, "settings.json")
            env = dict(os.environ, CLAUDE_SETTINGS=sp, SHORTPAL_PORT=str(free_port()), SHORTPAL_HOME=os.path.join(tmp, "my home"))
            inst = os.path.join(HERE, "install-claude-hooks.py")
            subprocess.run([sys.executable, inst, "--apply"], check=True, capture_output=True, env=env)
            with open(sp, encoding="utf-8") as f:
                command = json.load(f)["hooks"]["Stop"][0]["hooks"][0]["command"]
            self.assertIn("--env", command)
            self.assertEqual(subprocess.run(command, input=b"{}", timeout=30).returncode, 0)
            subprocess.run([sys.executable, inst, "--remove", "--apply"], check=True, capture_output=True, env=env)
            with open(sp, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["hooks"], {})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ShortcutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="shortpal-shortcuts-")
        cls.home = os.path.join(cls.tmp, "home")
        cls.port = free_port()
        cls.env = dict(os.environ, SHORTPAL_HOME=cls.home, SHORTPAL_PORT=str(cls.port), SHORTPAL_BIND="127.0.0.1",
                       SHORTPAL_DRY_RUN="1")  # never launch real apps or URLs during tests
        cls.log = server_log()
        cls.proc = subprocess.Popen([sys.executable, os.path.join(HERE, "server.py")], env=cls.env,
                                    stdout=cls.log, stderr=subprocess.STDOUT)
        cls.base = "http://127.0.0.1:%d" % cls.port
        for _ in range(50):
            try:
                req("GET", cls.base + "/healthz")
                break
            except Exception:
                time.sleep(0.1)
        with open(os.path.join(cls.home, "token")) as f:
            cls.token = f.read().strip()
        cls.auth = {"Authorization": "Bearer " + cls.token}
        cls.shortcuts = os.path.join(cls.home, "shortcuts.json")
        cls.drylog = os.path.join(cls.home, "shortcuts-dryrun.log")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(5)
        except Exception:
            cls.proc.kill()
        cls.log.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def cookie(self):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            resp = opener.open(self.base + "/pair?token=" + self.token, timeout=10)
            hdrs = dict(resp.headers)
        except urllib.error.HTTPError as e:
            hdrs = dict(e.headers)
            e.close()
        return hdrs.get("Set-Cookie", "").split(";")[0]

    def dry_lines(self):
        if not os.path.exists(self.drylog):
            return []
        with open(self.drylog) as f:
            return [json.loads(l) for l in f if l.strip()]

    def test_01_defaults_created_securely(self):
        self.assertTrue(os.path.exists(self.shortcuts))
        self.assertEqual(file_mode(self.shortcuts, 0o600), 0o600)
        with open(self.shortcuts, encoding="utf-8") as f:
            buttons = json.load(f)["buttons"]
        ids = [b["id"] for b in buttons]
        self.assertEqual(ids[:2], ["claude_app", "mail"])
        for b in buttons:
            self.assertIn(b["action"], ("open_app", "open_url"))

    def test_02_unauth_401_from_loopback(self):
        code, _, _ = req("GET", self.base + "/api/shortcuts")
        self.assertEqual(code, 401)
        code, _, _ = req("POST", self.base + "/api/shortcuts/mail/run", {})
        self.assertEqual(code, 401)
        code, _, _ = req("GET", self.base + "/api/shortcuts", headers={"Authorization": "Bearer " + "0" * 64})
        self.assertEqual(code, 401)
        self.assertEqual(self.dry_lines(), [])

    def test_03_list_only_ui_metadata(self):
        code, _, body = req("GET", self.base + "/api/shortcuts", headers=self.auth)
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertGreaterEqual(len(data["buttons"]), 8)
        for b in data["buttons"]:
            self.assertEqual(set(b.keys()), {"id", "label", "icon", "color", "group", "size"})
        text = body.decode("utf-8")
        for leak in ("open_app", "open_url", "https://", '"app"', '"url"', "action"):
            self.assertNotIn(leak, text)

    def test_04_run_valid_dry(self):
        before = len(self.dry_lines())
        code, _, body = req("POST", self.base + "/api/shortcuts/terminal/run", {"command": "rm -rf /", "app": "Calculator"}, headers=self.auth)
        self.assertEqual(code, 200)
        j = json.loads(body)
        self.assertTrue(j["ok"])
        self.assertEqual(j["result"], "dry-run")
        lines = self.dry_lines()
        self.assertEqual(len(lines), before + 1)
        self.assertEqual(lines[-1]["id"], "terminal")
        self.assertEqual(lines[-1]["argv0"], OPEN_APP)
        time.sleep(0.5)
        code, _, _ = req("POST", self.base + "/api/shortcuts/github/run", {}, headers=self.auth)
        self.assertEqual(code, 200)
        self.assertEqual(self.dry_lines()[-1]["id"], "github")

    def test_05_unknown_404(self):
        for sid in ("does_not_exist", "..", "Mail"):
            code, _, _ = req("POST", self.base + "/api/shortcuts/%s/run" % sid, {}, headers=self.auth)
            self.assertEqual(code, 404, sid)

    def test_06_cross_origin_blocked(self):
        c = self.cookie()
        before = len(self.dry_lines())
        code, _, _ = req("POST", self.base + "/api/shortcuts/finder/run", {}, headers={"Cookie": c, "Origin": "http://evil.example"})
        self.assertEqual(code, 403)
        code, _, _ = req("POST", self.base + "/api/shortcuts/finder/run", {}, headers={"Cookie": c})
        self.assertEqual(code, 403)  # cookie without same-origin Origin/Referer
        self.assertEqual(len(self.dry_lines()), before)
        code, _, _ = req("POST", self.base + "/api/shortcuts/finder/run", {}, headers={"Cookie": c, "Origin": self.base})
        self.assertEqual(code, 200)

    def test_06b_phone_can_ask_the_computer_to_open_studio(self):
        code, _, _ = req("POST", self.base + "/api/studio/open", {})
        self.assertEqual(code, 401)
        code, _, body = req("POST", self.base + "/api/studio/open", {}, headers=self.auth)
        self.assertEqual(code, 200, body)
        j = json.loads(body)
        self.assertTrue(j["ok"])
        text = body.decode("utf-8")
        for leak in ("token", "pair.html", "/studio", "http://"):
            self.assertNotIn(leak, text)
        code, _, _ = req("GET", self.base + "/studio")
        self.assertEqual(code, 401)

    def test_07_no_remote_editing(self):
        with open(self.shortcuts, encoding="utf-8") as f:
            before = f.read()
        for method in ("PUT", "DELETE", "PATCH"):
            for path in ("/api/shortcuts", "/api/shortcuts/mail", "/api/shortcuts/mail/run"):
                code, _, _ = req(method, self.base + path, {"id": "x", "action": "open_app", "app": "Calculator"})
                self.assertEqual(code, 401, (method, path))
                code, _, _ = req(method, self.base + path, {"id": "x"}, headers=self.auth)
                self.assertEqual(code, 405, (method, path))
        for path in ("/api/shortcuts", "/api/shortcuts/mail"):
            code, _, _ = req("POST", self.base + path, {"id": "evil", "action": "open_app", "app": "Calculator"}, headers=self.auth)
            self.assertEqual(code, 404, path)
        with open(self.shortcuts, encoding="utf-8") as f:
            self.assertEqual(f.read(), before)

    def test_08_invalid_local_entries_skipped(self):
        with open(self.shortcuts, encoding="utf-8") as f:
            original = f.read()
        try:
            data = json.loads(original)
            data["buttons"] += [
                {"id": "bad_scheme", "label": "x", "action": "open_url", "url": "file:///etc/passwd"},
                {"id": "bad_app", "label": "x", "action": "open_app", "app": "-b com.evil"},
                {"id": "bad_action", "label": "x", "action": "shell", "command": "id"},
                {"id": "Bad ID", "label": "x", "action": "open_app", "app": "Mail"},
            ]
            with open(self.shortcuts, "w", encoding="utf-8") as f:
                json.dump(data, f)
            code, _, body = req("GET", self.base + "/api/shortcuts", headers=self.auth)
            ids = [b["id"] for b in json.loads(body)["buttons"]]
            for bad in ("bad_scheme", "bad_app", "bad_action", "Bad ID"):
                self.assertNotIn(bad, ids)
            self.assertIsNotNone(json.loads(body)["warning"])
            code, _, _ = req("POST", self.base + "/api/shortcuts/bad_scheme/run", {}, headers=self.auth)
            self.assertEqual(code, 404)
        finally:
            with open(self.shortcuts, "w", encoding="utf-8") as f:
                f.write(original)

    def test_09_command_builder(self):
        sys.path.insert(0, HERE)
        import server
        self.assertEqual(server.build_command({"action": "open_app", "app": "Notes"}), ["open", "-a", "Notes"])
        self.assertEqual(server.build_command({"action": "open_url", "url": "https://claude.ai"}), ["open", "https://claude.ai"])
        for u in ("javascript:alert(1)", "file:///etc/passwd", "https://", "ftp://x", "https://a b"):
            self.assertFalse(server.valid_url(u), u)
        for a in ("-a", "../Apps/Evil", "a/b", ""):
            self.assertFalse(server.valid_app_name(a), a)
        with open(os.path.join(HERE, "server.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("shell=True", src)
        self.assertNotIn("os.system", src)

    def test_09b_zoom_commands_are_fixed_shortcuts(self):
        sys.path.insert(0, HERE)
        import server
        self.assertEqual(set(server.ZOOM_ACTIONS), set(server.ZOOM_MAC) | set(server.ZOOM_SLIDE_MAC))
        mute = server.build_command({"action": "zoom_mute"})
        self.assertEqual(mute[0], "osascript")
        self.assertIn('key code 0 using {command down, shift down}', mute[2])
        self.assertIn('process "zoom.us"', mute[2])
        self.assertNotIn("leave", mute[2].lower())
        record = server.build_command({"action": "zoom_record"})
        self.assertIn('key code 15 using {command down, shift down}', record[2])
        for action in server.ZOOM_ACTIONS:
            argv = server.build_command({"action": action})
            self.assertEqual(argv[0], "osascript", action)
            self.assertEqual(len(argv), 3, action)
            self.assertTrue(server.validate_button({"id": action, "label": action, "action": action}))
        self.assertIsNone(server.validate_button({"id": "zoom_leave", "label": "Leave", "action": "zoom_leave"}))

    def test_09e_zoom_slide_controls_keep_the_presentation_focused(self):
        sys.path.insert(0, HERE)
        import server
        self.assertIn("zoom_slide_next", server.ZOOM_ACTIONS)
        self.assertIn("zoom_slide_prev", server.ZOOM_ACTIONS)
        nxt = server.build_command({"action": "zoom_slide_next"})
        prev = server.build_command({"action": "zoom_slide_prev"})
        self.assertEqual(nxt[0], "osascript")
        self.assertEqual(prev[0], "osascript")
        self.assertIn("key code 124", nxt[2])
        self.assertIn("key code 123", prev[2])
        for argv in (nxt, prev):
            self.assertIn('process "zoom.us"', argv[2])
            self.assertNotIn('tell application "zoom.us" to activate', argv[2])
            self.assertIn("Keynote", argv[2])
            self.assertIn("Microsoft PowerPoint", argv[2])
        self.assertTrue(server.validate_button({"id": "zoom_slide_next", "label": "Next", "action": "zoom_slide_next"}))
        self.assertTrue(server.validate_button({"id": "zoom_slide_prev", "label": "Prev", "action": "zoom_slide_prev"}))

    def test_09c_teams_commands_are_fixed_shortcuts(self):
        sys.path.insert(0, HERE)
        import server
        self.assertEqual(set(server.TEAMS_ACTIONS), set(server.TEAMS_MAC))
        mute = server.build_command({"action": "teams_mute"})
        self.assertEqual(mute[0], "osascript")
        self.assertIn('key code 46 using {command down, shift down}', mute[2])
        self.assertIn('process "MSTeams"', mute[2])
        self.assertNotIn("end audio", mute[2].lower())
        for action in server.TEAMS_ACTIONS:
            argv = server.build_command({"action": action})
            self.assertEqual(argv[0], "osascript", action)
            self.assertEqual(len(argv), 3, action)
            self.assertTrue(server.validate_button({"id": action, "label": action, "action": action}))
        self.assertIsNone(server.validate_button({"id": "teams_leave", "label": "Leave", "action": "teams_leave"}))
        self.assertIsNone(server.validate_button({"id": "teams_chat", "label": "Chat", "action": "teams_chat"}))

    def test_09d_mac_meeting_needs_python_accessibility(self):
        sys.path.insert(0, HERE)
        import server
        if not server.IS_MAC or server.DRY_RUN:
            self.skipTest("macOS live shortcut path only")
        if server.mac_ax_trusted():
            self.skipTest("Python already has Accessibility")
        ok, msg = server.run_shortcut({"id": "zoom_chat", "label": "chat", "action": "zoom_chat"})
        self.assertFalse(ok)
        self.assertIn("Accessibility", msg)
        self.assertNotIn("osascript", msg.lower())

    def test_10_screen_peek_button_returns_an_image(self):
        with open(self.shortcuts, encoding="utf-8") as f:
            original = f.read()
        try:
            data = json.loads(original)
            data["buttons"].append({"id": "peek", "label": "Peek", "action": "screen_peek"})
            with open(self.shortcuts, "w", encoding="utf-8") as f:
                json.dump(data, f)
            code, _, body = req("GET", self.base + "/api/shortcuts", headers=self.auth)
            self.assertIn("peek", [b["id"] for b in json.loads(body)["buttons"]])
            self.assertNotIn(b"screen_peek", body)
            code, _, body = req("POST", self.base + "/api/shortcuts/peek/run", {}, headers=self.auth)
            self.assertEqual(code, 200, body)
            j = json.loads(body)
            self.assertTrue(j["ok"])
            self.assertTrue(j["image"].startswith("data:image/"), j["image"][:40])
        finally:
            with open(self.shortcuts, "w", encoding="utf-8") as f:
                f.write(original)


class ScreenPeekTests(unittest.TestCase):
    """screen_peek with screencapture, the OS boundary, replaced by a fake."""

    def peek(self, returncode, stderr="", writes=True):
        paths = []

        def fake_run(argv, **kw):
            paths.append(argv[-1])
            if writes:
                with open(argv[-1], "wb") as f:
                    f.write(b"\xff\xd8\xffJPEG")
            return subprocess.CompletedProcess(argv, returncode, "", stderr)
        with mock.patch.object(server, "IS_MAC", True), mock.patch.object(server, "DRY_RUN", False), \
                mock.patch.object(server.os.path, "isdir", return_value=True), \
                mock.patch.object(server.subprocess, "run", fake_run):
            return server.screen_peek(), paths

    def test_returns_the_image_and_keeps_no_file(self):
        (ok, msg, image), paths = self.peek(0)
        self.assertTrue(ok, msg)
        self.assertEqual(image, "data:image/jpeg;base64,/9j/SlBFRw==")
        self.assertFalse(os.path.exists(paths[0]))

    def test_capture_failure_reports_without_image(self):
        (result, paths) = self.peek(1, "could not create image from display", writes=False)
        self.assertEqual(result, (False, "Screen Recording permission required", None))

    def test_no_file_written_reports_without_image(self):
        (result, paths) = self.peek(0, writes=False)
        self.assertEqual(result, (False, "no image", None))

    def test_other_systems_are_not_supported(self):
        with mock.patch.object(server, "IS_MAC", False), mock.patch.object(server, "DRY_RUN", False):
            self.assertEqual(server.screen_peek(), (False, "not supported on this computer", None))

    def test_missing_screen_recording_permission_is_reported(self):
        (result, paths) = self.peek(1, "Screen Recording permission required", writes=False)
        self.assertEqual(result, (False, "Screen Recording permission required", None))

    def test_peek_asks_the_shortpal_app_to_capture(self):
        seen = []

        def fake_run(argv, **kw):
            seen.append(argv)
            with open(argv[-1], "wb") as f:
                f.write(b"\xff\xd8\xffJPEG")
            return subprocess.CompletedProcess(argv, 0, "", "")
        with mock.patch.object(server, "IS_MAC", True), mock.patch.object(server, "DRY_RUN", False), \
                mock.patch.object(server.os.path, "isdir", return_value=True), \
                mock.patch.object(server.subprocess, "run", fake_run):
            ok, msg, image = server.screen_peek()
        self.assertTrue(ok, msg)
        self.assertEqual(seen[0][:5], ["open", "-W", "-n", "/Applications/ShortPal.app", "--args"])
        self.assertEqual(seen[0][5], "peek")


class InitCliTests(unittest.TestCase):
    def run_cli(self, home, args, stdin=None, port=None):
        env = dict(os.environ, SHORTPAL_HOME=home, SHORTPAL_PORT=str(port or free_port()), SHORTPAL_DRY_RUN="1")
        return subprocess.run([sys.executable, os.path.join(HERE, "bin", "shortpal")] + args, input=stdin,
                              capture_output=True, text=True, env=env, timeout=30)

    def test_init_defaults_and_piped(self):
        tmp = tempfile.mkdtemp(prefix="shortpal-init-")
        try:
            home = os.path.join(tmp, "h")
            p = self.run_cli(home, ["init", "--defaults"])
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("shortpal start", p.stdout)
            for name in ("shortcuts.json", "token", "pair.html"):
                self.assertEqual(file_mode(os.path.join(home, name), 0o600), 0o600, name)
            with open(os.path.join(home, "token")) as f:
                tok = f.read()
            self.assertNotIn(tok.strip(), p.stdout)
            with open(os.path.join(home, "shortcuts.json"), encoding="utf-8") as f:
                ids = [b["id"] for b in json.load(f)["buttons"]]
            self.assertEqual(ids[:2], ["claude_app", "mail"])
            # piped interactive: choose Claude app + Mail + Gmail, add Safari and a link, reject file://
            p = self.run_cli(home, ["init"], stdin="1 2 10\napp: Safari\nlink: https://example.com\nlink: file:///etc/passwd\ndone\n")
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(os.path.join(home, "shortcuts.json"), encoding="utf-8") as f:
                buttons = json.load(f)["buttons"]
            ids = [b["id"] for b in buttons]
            self.assertEqual(ids[:3], ["claude_app", "mail", "gmail"])
            self.assertIn("safari", ids)
            self.assertTrue(any(b.get("url") == "https://example.com" for b in buttons))
            self.assertFalse(any(str(b.get("url", "")).startswith("file:") for b in buttons))
            with open(os.path.join(home, "token")) as f:
                self.assertEqual(f.read(), tok)  # existing key preserved
            self.assertTrue([x for x in os.listdir(home) if x.startswith("shortcuts.json.bak-")])
            p = self.run_cli(home, ["shortcuts"])
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("shortcuts.json", p.stdout)
            p = self.run_cli(home, ["shortcuts", "add-link", "py", "https://docs.python.org", "--label", "Python"])
            self.assertEqual(p.returncode, 0, p.stderr)
            p = self.run_cli(home, ["shortcuts", "add-link", "bad", "javascript:alert(1)"])
            self.assertNotEqual(p.returncode, 0)
            p = self.run_cli(home, ["studio", "show"])
            self.assertEqual(p.returncode, 0, p.stderr)
            shown = json.loads(p.stdout)
            self.assertIn("buttons", shown)
            self.assertNotIn(tok.strip(), p.stdout)
            self.assertNotIn("pair_url", p.stdout)
            payload = {
                "config": {"title": "השלט שלי", "columns": 3, "accent": "#da3633"},
                "buttons": shown["buttons"] + [{
                    "id": "dana", "label": "דנה", "icon": "💬", "color": "#2ea043",
                    "group": "Links", "size": "2x1", "action": "whatsapp", "phone": "972501234567"
                }],
            }
            p = self.run_cli(home, ["studio", "apply"], stdin=json.dumps(payload, ensure_ascii=False))
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            applied = json.loads(p.stdout)
            self.assertEqual(applied["config"]["title"], "השלט שלי")
            self.assertEqual(applied["config"]["columns"], 3)
            self.assertTrue(any(b["id"] == "dana" and b["action"] == "whatsapp" for b in applied["buttons"]))
            bad = {"buttons": [{"id": "bad", "label": "Bad", "action": "open_url", "url": "javascript:alert(1)"}]}
            p = self.run_cli(home, ["studio", "apply"], stdin=json.dumps(bad))
            self.assertNotEqual(p.returncode, 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_studio_apply_updates_running_server(self):
        tmp = tempfile.mkdtemp(prefix="shortpal-studio-cli-")
        proc = None
        log = server_log()
        try:
            home = os.path.join(tmp, "h")
            port = free_port()
            p = self.run_cli(home, ["init", "--defaults"], port=port)
            self.assertEqual(p.returncode, 0, p.stderr)
            env = dict(os.environ, SHORTPAL_HOME=home, SHORTPAL_PORT=str(port),
                       SHORTPAL_BIND="127.0.0.1", SHORTPAL_DRY_RUN="1")
            proc = subprocess.Popen([sys.executable, os.path.join(HERE, "server.py")], env=env,
                                    stdout=log, stderr=subprocess.STDOUT)
            for _ in range(50):
                try:
                    req("GET", "http://127.0.0.1:%d/healthz" % port)
                    break
                except Exception:
                    time.sleep(0.1)
            p = self.run_cli(home, ["studio", "apply"], stdin=json.dumps({"config": {"title": "Live Board"}}), port=port)
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            with open(os.path.join(home, "config.json"), encoding="utf-8") as f:
                self.assertEqual(json.load(f)["title"], "Live Board")
            with open(os.path.join(home, "token")) as f:
                self.assertNotIn(f.read().strip(), p.stdout)
        finally:
            if proc:
                proc.terminate()
                try:
                    proc.wait(5)
                except Exception:
                    proc.kill()
            log.close()
            shutil.rmtree(tmp, ignore_errors=True)




class StudioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="shortpal-studio-")
        cls.home = os.path.join(cls.tmp, "home")
        cls.port = free_port()
        env = dict(os.environ, SHORTPAL_HOME=cls.home, SHORTPAL_PORT=str(cls.port), SHORTPAL_BIND="0.0.0.0",
                   SHORTPAL_DRY_RUN="1")
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("10.255.255.255", 1))
            cls.lan_ip = s.getsockname()[0]
        except OSError:
            cls.lan_ip = "127.0.0.1"
        finally:
            s.close()
        cls.log = server_log()
        cls.proc = subprocess.Popen([sys.executable, os.path.join(HERE, "server.py")], env=env,
                                    stdout=cls.log, stderr=subprocess.STDOUT)
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.lan = "http://%s:%d" % (cls.lan_ip, cls.port)
        for _ in range(50):
            try:
                req("GET", cls.base + "/healthz")
                break
            except Exception:
                time.sleep(0.1)
        with open(os.path.join(cls.home, "token")) as f:
            cls.token = f.read().strip()
        cls.auth = {"Authorization": "Bearer " + cls.token}
        cls.origin = {"Origin": cls.base}

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(5)
        except Exception:
            cls.proc.kill()
        cls.log.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def admin(self, method, path, body=None, headers=None, base=None):
        h = dict(self.auth)
        h.update(self.origin)
        h.update(headers or {})
        return req(method, (base or self.base) + path, body, h)

    def cookie_for(self, token_session_base=None):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            resp = opener.open(self.base + "/pair?token=" + self.token, timeout=10)
            code, hdrs = resp.status, dict(resp.headers)
        except urllib.error.HTTPError as e:
            code, hdrs = e.code, dict(e.headers)
            e.close()
        return code, hdrs

    def dry(self):
        p = os.path.join(self.home, "shortcuts-dryrun.log")
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return [json.loads(l) for l in f if l.strip()]

    def test_00_framing_panel_same_origin_studio_never(self):
        _, hdrs = self.cookie_for()
        cookie = {"Cookie": hdrs.get("Set-Cookie", "").split(";")[0]}
        code, h, _ = req("GET", self.base + "/", headers=cookie)
        self.assertEqual(code, 200)
        self.assertIn("frame-ancestors 'self'", h.get("Content-Security-Policy", ""))
        self.assertEqual(h.get("X-Frame-Options"), "SAMEORIGIN")
        code, h, _ = req("GET", self.base + "/studio", headers=cookie)
        self.assertEqual(code, 200)
        csp = h.get("Content-Security-Policy", "")
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("frame-src 'self'", csp)
        self.assertEqual(h.get("X-Frame-Options"), "DENY")

    def test_00b_every_other_response_denies_framing(self):
        _, hdrs = self.cookie_for()
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY", "/pair redirect")
        for path in ("/", "/api/stats", "/icon.svg"):
            _, h, _ = req("GET", self.base + path)
            self.assertEqual(h.get("X-Frame-Options"), "DENY", path)
        with OPENER.open(urllib.request.Request(self.base + "/events", headers=self.auth), timeout=10) as resp:
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY", "/events")

    def test_00c_stdlib_error_pages_deny_framing(self):
        code, h, _ = req("BREW", self.base + "/")
        self.assertEqual(code, 501)
        self.assertEqual(h.get("X-Frame-Options"), "DENY")
        self.assertEqual(h.get("X-Content-Type-Options"), "nosniff")

    # ---- boundary
    def test_01_studio_boundary(self):
        if self.lan_ip.startswith("127."):
            self.skipTest("no non-loopback address")
        for path in ("/studio", "/api/admin/state", "/api/admin/apps", "/api/admin/pairing", "/studio-qr.js"):
            code, _, _ = req("GET", self.base + path)
            self.assertEqual(code, 401, "loopback unauth " + path)
            code, _, _ = req("GET", self.lan + path)
            self.assertEqual(code, 403, "lan unauth " + path)
            code, _, _ = req("GET", self.lan + path, headers=self.auth)
            self.assertEqual(code, 403, "lan auth " + path)
            code, _, body = req("GET", self.base + path, headers=self.auth)
            self.assertEqual(code, 200, "loopback auth " + path)
        code, _, _ = req("GET", self.lan + "/studio", headers={"Cookie": "dp_session=" + "0" * 64})
        self.assertEqual(code, 403)

    def test_01b_lan_gets_403_for_every_method_on_studio_paths(self):
        if self.lan_ip.startswith("127."):
            self.skipTest("no non-loopback address")
        for m, path in (("PATCH", "/api/admin/config"), ("OPTIONS", "/api/admin/state"), ("POST", "/studio"),
                        ("PUT", "/studio"), ("DELETE", "/studio-qr.js"), ("PATCH", "/studio.html")):
            for h in ({}, self.auth):
                code, _, _ = req(m, self.lan + path, headers=h)
                self.assertEqual(code, 403, "%s %s %s" % (m, path, bool(h)))

    def test_01c_unauthenticated_studio_html_vs_json(self):
        code, h, body = req("GET", self.base + "/studio", headers={"Accept": "text/html,application/xhtml+xml"})
        self.assertEqual(code, 401)
        self.assertTrue(h.get("Content-Type", "").startswith("text/html"))
        self.assertIn(b"pair.html", body)
        self.assertIn(self.home.encode(), body)
        code, _, body = req("GET", self.base + "/studio", headers={"Accept": "application/json"})
        self.assertEqual(code, 401)
        self.assertIn(b'"unauthorized"', body)

    def test_02_admin_writes_boundary_and_csrf(self):
        if self.lan_ip.startswith("127."):
            self.skipTest("no non-loopback address")
        writes = [("PUT", "/api/admin/config", {"columns": 3}), ("PUT", "/api/admin/shortcuts", {"buttons": []}),
                  ("POST", "/api/admin/rotate-token", {}), ("DELETE", "/api/admin/logo", None)]
        for m, path, body in writes:
            code, _, _ = req(m, self.lan + path, body, dict(self.auth, Origin=self.lan))
            self.assertEqual(code, 403, "lan " + path)
            code, _, _ = req(m, self.base + path, body, {"Origin": self.base})
            self.assertEqual(code, 401, "loopback unauth " + path)
            code, _, _ = req(m, self.base + path, body, self.auth)
            self.assertEqual(code, 403, "missing origin " + path)
            code, _, _ = req(m, self.base + path, body, dict(self.auth, Origin="http://evil.example"))
            self.assertEqual(code, 403, "foreign origin " + path)
        # nothing changed by rejected writes
        code, _, body = req("GET", self.base + "/api/admin/state", headers=self.auth)
        self.assertGreater(len(json.loads(body)["buttons"]), 0)
        code, _, _ = req("GET", self.base + "/api/stats", headers=self.auth)
        self.assertEqual(code, 200)

    def test_03_pair_next_studio(self):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        try:
            resp = opener.open(self.base + "/pair?token=" + self.token + "&next=/studio", timeout=10)
            hdrs = dict(resp.headers)
        except urllib.error.HTTPError as e:
            hdrs = dict(e.headers)
            e.close()
        self.assertEqual(hdrs.get("Location"), "/studio")
        self.assertIn("HttpOnly", hdrs.get("Set-Cookie", ""))
        cookie = hdrs.get("Set-Cookie", "").split(";")[0]
        code, _, body = req("GET", self.base + "/studio", headers={"Cookie": cookie})
        self.assertEqual(code, 200)
        self.assertIn(b"Studio", body)
        # open redirect is not allowed
        try:
            resp = opener.open(self.base + "/pair?token=" + self.token + "&next=https://evil.example", timeout=10)
            hdrs = dict(resp.headers)
        except urllib.error.HTTPError as e:
            hdrs = dict(e.headers)
            e.close()
        self.assertEqual(hdrs.get("Location"), "/")
        with open(os.path.join(self.home, "pair.html"), encoding="utf-8") as f:
            pair = f.read()
        self.assertIn("next=/studio", pair)
        self.assertIn("פתח פאנל עריכה מקומי", pair)
        self.assertIn('class="logo"', pair)
        self.assertIn("/icon-180.png", pair)
        self.assertEqual(file_mode(os.path.join(self.home, "pair.html"), 0o600), 0o600)
        code, hdrs, body = req("GET", self.base + "/icon-180.png")
        self.assertEqual(code, 200)
        self.assertEqual(hdrs.get("Content-Type"), "image/png")
        self.assertTrue(body.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_03b_studio_shows_home_screen_pair_code(self):
        code, _, body = self.admin("GET", "/api/admin/pairing")
        self.assertEqual(code, 200)
        pair_code = json.loads(body).get("pair_code") or ""
        self.assertRegex(pair_code, r"^[A-Z2-9]{8}$")
        r = urllib.request.Request(self.base + "/pair-code", data=("code=" + pair_code).encode(), method="POST",
                                   headers={"Content-Type": "application/x-www-form-urlencoded"})

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            resp = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect).open(r, timeout=10)
            code, hdrs = resp.status, dict(resp.headers)
        except urllib.error.HTTPError as e:
            code, hdrs = e.code, dict(e.headers)
            e.close()
        self.assertEqual(code, 303)
        self.assertIn("dp_session=", hdrs.get("Set-Cookie", ""))
        code, _, body = self.admin("GET", "/studio")
        self.assertEqual(code, 200)
        self.assertIn(b'id="pairCode"', body)

    # ---- logo
    def test_04_logo_validation(self):
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
        jpg = b"\xff\xd8\xff\xe0" + b"\x00" * 64
        webp = b"RIFF" + b"\x00\x00\x00\x00" + b"WEBP" + b"\x00" * 64
        svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
        html = b"<html><body><script>alert(1)</script></body></html>"
        for data, ext in ((png, "png"), (jpg, "jpg"), (webp, "webp")):
            code, _, body = self.admin("POST", "/api/admin/logo", None)
            r = urllib.request.Request(self.base + "/api/admin/logo", data=data, method="POST",
                                       headers=dict(self.auth, Origin=self.base, **{"Content-Type": "application/octet-stream"}))
            with OPENER.open(r, timeout=10) as resp:
                self.assertEqual(resp.status, 200, ext)
            p = os.path.join(self.home, "logo." + ext)
            self.assertTrue(os.path.exists(p))
            self.assertEqual(file_mode(p, 0o600), 0o600)
            logos = [x for x in os.listdir(self.home) if x.startswith("logo.")]
            self.assertEqual(logos, ["logo." + ext])
            code, hdrs, body = req("GET", self.base + "/api/logo", headers=self.auth)
            self.assertEqual(code, 200)
            self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
            self.assertTrue(hdrs.get("Content-Type", "").startswith({"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp"}[ext]))
            self.assertEqual(body, data)
        for bad in (svg, html, b"GIF89a" + b"\x00" * 20):
            r = urllib.request.Request(self.base + "/api/admin/logo", data=bad, method="POST",
                                       headers=dict(self.auth, Origin=self.base, **{"Content-Type": "image/png"}))
            try:
                with OPENER.open(r, timeout=10) as resp:
                    code = resp.status
            except urllib.error.HTTPError as e:
                code = e.code
                e.close()
            self.assertEqual(code, 415)
        big = b"\x89PNG\r\n\x1a\n" + b"\x00" * (1024 * 1024 + 10)
        r = urllib.request.Request(self.base + "/api/admin/logo", data=big, method="POST",
                                   headers=dict(self.auth, Origin=self.base))
        try:
            with OPENER.open(r, timeout=10) as resp:
                code = resp.status
        except urllib.error.HTTPError as e:
            code = e.code
            e.close()
        except (ConnectionError, urllib.error.URLError):
            code = 413
        self.assertIn(code, (400, 413))
        code, _, _ = req("GET", self.base + "/api/logo")
        self.assertEqual(code, 401)
        code, _, _ = self.admin("DELETE", "/api/admin/logo")
        self.assertEqual(code, 200)
        code, _, _ = req("GET", self.base + "/api/logo", headers=self.auth)
        self.assertEqual(code, 404)

    # ---- buttons: whatsapp, mailto, sizes
    def current_buttons(self):
        code, _, body = req("GET", self.base + "/api/admin/state", headers=self.auth)
        return json.loads(body)["buttons"]

    def test_05_whatsapp_mailto_sizes(self):
        buttons = self.current_buttons()
        buttons += [
            {"id": "wa", "label": "וואטסאפ", "icon": "💬", "color": "#2ea043", "group": "תקשורת", "action": "whatsapp",
             "phone": "+972 50-123-4567", "message": "שלום & hi", "size": "2x1"},
            {"id": "ml", "label": "מייל", "icon": "✉️", "color": "#388bfd", "group": "תקשורת", "action": "mailto",
             "email": "me@example.com", "subject": "Hello there", "size": "1x2"},
            {"id": "big", "label": "גדול", "action": "open_app", "app": "Notes", "size": "2x2"},
            {"id": "badsize", "label": "x", "action": "open_app", "app": "Notes", "size": "9x9"},
        ]
        code, _, body = self.admin("PUT", "/api/admin/shortcuts", {"buttons": buttons})
        self.assertEqual(code, 200, body)
        saved = {b["id"]: b for b in json.loads(body)["buttons"]}
        self.assertEqual(saved["wa"]["phone"], "972501234567")
        self.assertEqual(saved["wa"]["size"], "2x1")
        self.assertEqual(saved["ml"]["size"], "1x2")
        self.assertEqual(saved["big"]["size"], "2x2")
        self.assertEqual(saved["badsize"]["size"], "1x1")
        code, _, body = req("GET", self.base + "/api/shortcuts", headers=self.auth)
        pub = {b["id"]: b for b in json.loads(body)["buttons"]}
        self.assertEqual(pub["wa"]["size"], "2x1")
        self.assertNotIn("phone", pub["wa"])
        self.assertNotIn("email", pub["ml"])
        before = len(self.dry())
        for sid in ("wa", "ml"):
            code, _, _ = req("POST", self.base + "/api/shortcuts/%s/run" % sid, {}, headers=self.auth)
            self.assertEqual(code, 200)
            time.sleep(0.5)
        runs = self.dry()[before:]
        self.assertEqual(runs[0]["argv0"], OPEN_LINK)
        self.assertEqual(runs[0]["target"], "https://wa.me/972501234567?text=%D7%A9%D7%9C%D7%95%D7%9D%20%26%20hi")
        self.assertEqual(runs[1]["target"], "mailto:me@example.com?subject=Hello%20there")
        # invalid phone / email rejected by admin save
        for bad in ({"id": "b1", "action": "whatsapp", "phone": "12"},
                    {"id": "b2", "action": "whatsapp", "phone": "97250abc1234"},
                    {"id": "b3", "action": "mailto", "email": "not-an-email"},
                    {"id": "b4", "action": "mailto", "email": "a@b.c\r\nBcc: x@y.z"},
                    {"id": "b5", "action": "open_url", "url": "javascript:alert(1)"}):
            code, _, _ = self.admin("PUT", "/api/admin/shortcuts", {"buttons": [bad]})
            self.assertEqual(code, 400, bad)
        sys.path.insert(0, HERE)
        import server
        self.assertEqual(server.build_command({"action": "whatsapp", "phone": "972501234567"}), ["open", "https://wa.me/972501234567"])
        self.assertEqual(server.build_command({"action": "mailto", "email": "me@example.com"}), ["open", "mailto:me@example.com"])

    # ---- config + SSE
    def test_06_config_and_sse(self):
        code, _, body = self.admin("PUT", "/api/admin/config", {"title": "הפאנל שלי", "subtitle": "Studio", "accent": "#d97757",
                                                                  "columns": 3, "scale": "large", "screensaver_minutes": 1})
        self.assertEqual(code, 200, body)
        p = os.path.join(self.home, "config.json")
        self.assertEqual(file_mode(p, 0o600), 0o600)
        code, _, body = req("GET", self.base + "/api/config", headers=self.auth)
        cfg = json.loads(body)
        self.assertEqual((cfg["title"], cfg["columns"], cfg["scale"], cfg["screensaver_minutes"], cfg["accent"]),
                         ("הפאנל שלי", 3, "large", 1, "#d97757"))
        for bad in ({"columns": 5}, {"scale": "huge"}, {"screensaver_minutes": 2}, {"accent": "red"}):
            code, _, _ = self.admin("PUT", "/api/admin/config", bad)
            self.assertEqual(code, 400, bad)
        code, _, _ = req("GET", self.base + "/api/config")
        self.assertEqual(code, 401)
        # SSE broadcast
        r = urllib.request.Request(self.base + "/events", headers=self.auth)
        resp = OPENER.open(r, timeout=10)
        try:
            # consume initial config event
            got = b""
            deadline = time.time() + 5
            while time.time() < deadline and b"event: config_updated" not in got:
                got += resp.readline()
            self.admin("PUT", "/api/admin/config", {"columns": 4})
            got = b""
            deadline = time.time() + 6
            while time.time() < deadline:
                line = resp.readline()
                got += line
                if b"event: config_updated" in got and b'"columns": 4' in got:
                    break
            self.assertIn(b"event: config_updated", got)
            self.assertIn(b'"columns": 4', got)
        finally:
            resp.close()

    # ---- rotation
    def test_07_rotate_token(self):
        _, hdrs = self.cookie_for()
        old_cookie = hdrs.get("Set-Cookie", "").split(";")[0]
        old_token = self.token
        code, _, _ = req("GET", self.base + "/api/stats", headers={"Cookie": old_cookie})
        self.assertEqual(code, 200)
        code, rh, _ = self.admin("POST", "/api/admin/rotate-token", {})
        self.assertEqual(code, 200)
        new_cookie = rh.get("Set-Cookie", "")
        self.assertIn("HttpOnly", new_cookie)
        self.assertIn("SameSite=Lax", new_cookie)
        self.assertEqual(rh.get("X-Frame-Options"), "DENY")
        with open(os.path.join(self.home, "token")) as f:
            new_token = f.read().strip()
        self.assertNotEqual(new_token, old_token)
        self.assertEqual(len(new_token), 64)
        self.assertEqual(file_mode(os.path.join(self.home, "token"), 0o600), 0o600)
        code, _, _ = req("GET", self.base + "/api/stats", headers={"Authorization": "Bearer " + old_token})
        self.assertEqual(code, 401)
        code, _, _ = req("GET", self.base + "/api/stats", headers={"Cookie": old_cookie})
        self.assertEqual(code, 401)
        code, _, _ = req("GET", self.base + "/api/admin/state", headers={"Cookie": new_cookie.split(";")[0]})
        self.assertEqual(code, 200)
        code, _, _ = req("GET", self.base + "/pair?token=" + old_token)
        self.assertEqual(code, 401)
        with open(os.path.join(self.home, "pair.html"), encoding="utf-8") as f:
            self.assertIn(new_token, f.read())
        type(self).token = new_token
        type(self).auth = {"Authorization": "Bearer " + new_token}

    def test_08_rotate_token_closes_open_sse(self):
        r = urllib.request.Request(self.base + "/events", headers=self.auth)
        with OPENER.open(r, timeout=5) as resp:
            first = resp.readline()
            self.assertTrue(first.startswith(b"event:"))
            code, _, _ = self.admin("POST", "/api/admin/rotate-token", {})
            self.assertEqual(code, 200)
            # Stream must close promptly after key rotation without waiting for timeout.
            t0 = time.time()
            rest = resp.read()
            self.assertLess(time.time() - t0, 4.0)
            self.assertIsNotNone(rest)
        with open(os.path.join(self.home, "token")) as f:
            new_token = f.read().strip()
        type(self).token = new_token
        type(self).auth = {"Authorization": "Bearer " + new_token}


if __name__ == "__main__":
    unittest.main(verbosity=2)
