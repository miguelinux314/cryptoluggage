#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl gui`: the local web server (cryptoluggage/web.py).

Everything runs against a real WebServer on a free loopback port (never the production 10099) with an
http.client client, a fake clock for throttling and session expiry, and the software FIDO2 authenticator.
No browser, no real hardware.
"""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import http.client
import io
import json
import os
os.environ.setdefault("CRYPTOLUGGAGE_NO_UPDATE_CHECK", "1")
os.environ.setdefault("CRYPTOLUGGAGE_NO_TRAY", "1")        # no PyPI lookups from the tests
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from fake_fido2 import FakeCtap2Device
from cryptoluggage import Luggage, gui_setup, web

PASS = "correct horse battery staple 1"
WEBUI_PASS = "webui passphrase 1 two three"


def _fast_create_new(path, passphrase, **kwargs):
    return Luggage._create_new_for_tests(path=path, passphrase=passphrase, kdf="pbkdf2", allow_pbkdf2=True)


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


FRAMED = {"Content-Type": "application/vnd.cryptoluggage.framed"}


def frame(body, **tamper):
    """The body the page sends when it carries passkey secrets: 4 bytes = length of the JSON part, the JSON part (the
    secrets taken out, "_bin" saying where each one is), then the raw secrets. `tamper` replaces parts for malformed-frame tests."""
    import base64
    body = json.loads(json.dumps(body))
    passkey, raw, spec = body.get("passkey", {}), b"", {}
    for name in ("prf", "prf_check"):
        if name in passkey:
            data = base64.b64decode(passkey.pop(name))
            spec["passkey." + name] = [len(raw), len(data)]
            raw += data
    body["_bin"] = tamper.get("spec", spec)
    head = json.dumps(body).encode()
    return (tamper.get("size", len(head))).to_bytes(4, "big") + head + tamper.get("raw", raw)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-web-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        patch = unittest.mock.patch.object(Luggage, "create_new", side_effect=_fast_create_new)
        patch.start()
        self.addCleanup(patch.stop)
        account = os.path.join(self.dir, "account")                # the account's home directory: scratch
        env = unittest.mock.patch.dict(os.environ, {
            "CRYPTOLUGGAGE_TEST_ACCOUNT_HOME": account,
            "CRYPTOLUGGAGE_RUNTIME_DIR": self.dir, "CRYPTOLUGGAGE_NO_TPM": "1",
            "XDG_STATE_HOME": os.path.join(self.dir, "state"), "XDG_DATA_HOME": os.path.join(self.dir, "data")})
        env.start()
        self.addCleanup(env.stop)
        self.clock = FakeClock()
        self.webui_path = os.path.join(account, ".config", "cryptoluggage", "webui.lug")
        self.assertEqual(web.default_webui_path(), self.webui_path)    # before anything is made there
        self.root = os.path.join(self.dir, "work")
        os.makedirs(self.root)
        self.start()

    def start(self, **app_kwargs):
        self.port = free_port()
        kwargs = dict(port=self.port, webui_path=self.webui_path, root=self.root, clock=self.clock,
                      log=io.StringIO(), session_idle=300)
        kwargs.update(app_kwargs)
        self.app = web.App(**kwargs)
        self.httpd = web.WebServer(self.app)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.token = None

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.app.shutdown()

    # ---- client ----
    def request(self, verb, path, body=None, headers=None, token="default", origin="default", raw_body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        hdrs = {}
        if token == "default":
            token = self.token
        if token:
            hdrs["Authorization"] = "Bearer " + token
        if verb == "POST":
            hdrs["Content-Type"] = "application/json"
            hdrs["Origin"] = f"http://127.0.0.1:{self.port}" if origin == "default" else origin
            if hdrs["Origin"] is None:
                del hdrs["Origin"]
        hdrs.update(headers or {})
        data = raw_body if raw_body is not None else (json.dumps(body if body is not None else {}) if verb == "POST" else None)
        try:
            conn.request(verb, path, body=data, headers=hdrs)
            response = conn.getresponse()
            payload = response.read()
            try:
                parsed = json.loads(payload)
            except ValueError:
                parsed = payload
            return response.status, parsed, response
        finally:
            conn.close()

    def post(self, path, body=None, **kw):
        return self.request("POST", path, body, **kw)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def ok(self, path, body=None, verb="POST"):
        status, reply, _ = self.request(verb, path, body)
        self.assertEqual(status, 200, reply)
        self.assertTrue(reply["ok"], reply)
        return reply["result"]

    def make_gui(self, passphrase=WEBUI_PASS):
        """The GUI luggage as a set-up in the terminal leaves it (the server cannot make one; the set-up itself is
        tested in test_gui_setup.py)."""
        os.makedirs(os.path.dirname(self.webui_path), mode=0o700, exist_ok=True)
        _fast_create_new(self.webui_path, bytearray(passphrase.encode())).close()
        os.chmod(self.webui_path, 0o600)

    def first_run(self, passphrase=WEBUI_PASS):
        """A GUI set up for the first time, and unlocked."""
        self.make_gui(passphrase)
        status, reply = self.unlock(passphrase)
        self.assertEqual(status, 200, reply)
        return reply["result"]

    def unlock(self, passphrase=WEBUI_PASS):
        status, reply, _ = self.post("/api/gate/unlock", {"passphrase": passphrase}, token=None)
        if status == 200:
            self.token = reply["result"]["token"]
        return status, reply

    def open_id(self, path, passphrase=PASS):
        """Open it in the session: the id every later request about it must carry."""
        return self.ok("/api/luggage.open", {"path": path, "passphrase": passphrase})["luggage"]

    def make_luggage(self, name="a.lug", passphrase=PASS):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        _fast_create_new(path, bytearray(passphrase.encode())).close()
        return path


class TestGate(Base):
    def test_everything_but_the_gate_is_401_before_unlock(self):
        self.first_run()
        self.post("/api/session.lock")
        self.token = None
        get_paths = ["/api/events", "/api/session.state", "/api/browser.list", "/api/nope", "/nothing",
                     "/api/secrets.list", "/api/", "/api", "/../etc/passwd", "/webui/app.js"]
        for path in get_paths:
            status, reply, _ = self.get(path)
            self.assertEqual(status, 401, path)
        post_paths = ["/api/luggage.open", "/api/luggage.create", "/api/secrets.list", "/api/secrets.get",
                      "/api/files.tree", "/api/keys.add", "/api/sign.sign", "/api/session.lock",
                      "/api/recents.pin", "/api/recents.add", "/api/recents.delete", "/api/disk.read_text", "/api/disk.write_text", "/api/disk.choose_file", "/api/disk.choose_folder", "/api/disk.check_new",
                      "/api/luggage.provide", "/api/nope.nothing", "/api/app.version", "/api/luggage.info"]
        for path in post_paths:
            status, reply, _ = self.post(path, {"path": "/etc/passwd"})
            self.assertEqual(status, 401, path)
        for path in post_paths:        # a bad token is no better than none
            status, _, _ = self.post(path, {}, token="not-the-token")
            self.assertEqual(status, 401, path)

    def test_the_server_cannot_create_or_replace_the_gui_luggage(self):
        """Every route that could is gone: without a token they are 401 like any unknown path, with one 404."""
        gone = ("/api/gate/first_run", "/api/gate/strength", "/api/gate/setup", "/api/gate/create")
        bodies = ({"kind": "password", "passphrase": WEBUI_PASS}, {"kind": "none", "confirm": "OPEN"},
                  {"path": self.webui_path, "kind": "none", "confirm": "OPEN", "gui_config": True})
        for path in gone:
            for body in bodies:
                self.assertEqual(self.post(path, body, token=None)[0], 401, path)
        self.assertFalse(os.path.exists(os.path.dirname(self.webui_path)))
        for path, body in (("/api/gate/unlock", {"passphrase": ""}), ("/api/gate/auto", {}), ("/api/gate/try_empty", {})):
            status, reply, _ = self.post(path, body, token=None)
            self.assertEqual((status, reply["error"]["code"]), (409, "no_gui"), path)
        self.assertEqual(self.post("/api/gate/provide", {"kind": "pin", "value": "1"}, token=None)[0], 400)
        self.assertEqual(self.post("/api/gate/reset", {"confirm": True}, token=None)[0], 401)
        self.assertFalse(os.path.exists(os.path.dirname(self.webui_path)))
        self.first_run()
        with open(self.webui_path, "rb") as handle:
            before = handle.read()
        for path in gone:
            for body in bodies:
                self.assertEqual(self.post(path, body)[0], 404, path)
        with open(self.webui_path, "rb") as handle:
            self.assertEqual(handle.read(), before)

    def test_no_passphrase_webui_luggage_opens_by_itself(self):
        self.make_gui("")
        status, reply, _ = self.post("/api/gate/try_empty", {}, token=None)
        self.assertEqual((status, reply["result"]["opened"]), (200, True), reply)
        self.token = reply["result"]["token"]
        self.ok("/api/session.lock", {})
        state = self.get("/api/gate/state")[1]["result"]
        self.assertTrue(state["webui"]["empty_passphrase"])                 # the unlock page may send an empty one
        status, reply = self.unlock("")
        self.assertEqual(status, 200, reply)
        self.ok("/api/session.lock", {})
        # once known to work, the empty passphrase is tried by itself every time the GUI is to be unlocked
        for _ in range(2):
            status, reply, _ = self.post("/api/gate/auto", {}, token=None)
            self.assertEqual((status, reply["result"]["opened"]), (200, True), reply)
            self.token = reply["result"]["token"]
            self.ok("/api/session.lock", {})
        # a fresh server run tries the empty passphrase by itself, without the throttle noticing
        self.httpd.shutdown(); self.httpd.server_close(); self.app.shutdown()
        self.start()
        status, reply, _ = self.post("/api/gate/try_empty", {}, token=None)
        self.assertEqual(status, 200, reply)
        self.assertTrue(reply["result"]["opened"])
        self.assertIn("token", reply["result"])

    def test_try_empty_does_nothing_for_a_real_passphrase_and_costs_no_attempt(self):
        self.first_run()
        self.ok("/api/session.lock", {})
        for _ in range(3):
            status, reply, _ = self.post("/api/gate/try_empty", {}, token=None)
            self.assertEqual((status, reply["result"]["opened"]), (200, False))
        self.assertEqual(self.app.throttle.retry_after(), 0)               # not counted as wrong attempts
        self.assertEqual(self.unlock(WEBUI_PASS)[0], 200)                   # the real passphrase still works at once

    def test_unlock_methods_and_the_automatic_attempt(self):
        self.first_run()
        self.ok("/api/session.lock", {})
        status, reply, _ = self.post("/api/gate/auto", {}, token=None)               # nothing automatic for a passphrase
        self.assertEqual((status, reply["result"]["opened"]), (200, False))
        self.assertEqual(self.post("/api/gate/unlock", {"method": "bogus"}, token=None)[0], 400)
        self.assertEqual(self.post("/api/gate/unlock", {"method": "passphrase"}, token=None)[0], 400)   # needs the passphrase
        status, reply, _ = self.post("/api/gate/unlock", {"method": "tpm"}, token=None)
        self.assertEqual((status, reply["error"]["code"]), (401, "unlock_failed"))     # no TPM keyslot here
        self.assertEqual(self.app.throttle.retry_after(), 0)                          # a TPM miss is not a wrong guess
        status, reply, _ = self.post("/api/gate/unlock", {"method": "passphrase", "passphrase": WEBUI_PASS}, token=None)
        self.assertEqual(status, 200, reply)

    def test_gate_state_does_not_publish_the_configuration_path(self):
        """The gate state is public (any local process can GET it): the GUI luggage's path (the home directory, the
        user name) is nothing the page needs."""
        self.first_run()
        self.ok("/api/session.lock")
        state = self.get("/api/gate/state", token=None)[1]["result"]
        self.assertNotIn("path", state["webui"])
        # Nothing in it names the file: the page shows `cl gui reset`, which finds it by itself. The one path is the
        # program to type in place of `cl` (under the home directory it says "~", not the home directory).
        state.pop("program", None)
        text = json.dumps(state)
        self.assertNotIn(os.path.dirname(os.path.dirname(self.webui_path)), text)
        self.assertNotIn("command", text)

    def test_gate_state_tells_the_version_before_unlock(self):
        import cryptoluggage
        status, reply, _ = self.get("/api/gate/state")
        self.assertEqual(status, 200)
        self.assertEqual(reply["result"]["version"], cryptoluggage.__version__)

    def test_public_pages_before_unlock(self):
        for path in ("/", "/app.js", "/logo.js", "/style.css"):
            status, body, response = self.get(path)
            self.assertEqual(status, 200, path)
        status, reply, _ = self.get("/api/gate/state")
        self.assertEqual(status, 200)
        self.assertEqual(reply["result"]["state"], "no_gui")
        self.assertEqual(self.get("/api/gate/events?after=0&wait=0")[0], 200)

    def test_unlocking_gives_a_long_token(self):
        result = self.first_run()
        self.assertGreaterEqual(len(result["token"]), 43)               # 256 bits, urlsafe base64
        self.assertEqual(self.ok("/api/session.state", verb="GET")["root"], self.root)

    def test_no_cookie_and_no_cors_and_security_headers(self):
        self.make_gui()
        status, _, response = self.post("/api/gate/unlock", {"passphrase": WEBUI_PASS})
        self.assertEqual(status, 200)
        for response_ in [response, self.get("/")[2], self.get("/api/gate/state")[2], self.get("/api/nope")[2],
                                 self.request("OPTIONS", "/api/gate/unlock")[2]]:
            names = {k.lower() for k, _ in response_.getheaders()}
            self.assertNotIn("set-cookie", names)
            self.assertFalse(any(n.startswith("access-control-") for n in names), names)
        page = self.get("/")[2]
        self.assertEqual(page.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(page.getheader("Referrer-Policy"), "no-referrer")
        self.assertEqual(page.getheader("Cache-Control"), "no-store")
        csp = page.getheader("Content-Security-Policy")
        self.assertIn("default-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("http", csp)
        self.assertIn("frame-src 'none'", csp)              # PDFs are drawn on a canvas: nothing is framed
        self.assertIn("object-src 'none'", csp)
        self.assertEqual(self.request("OPTIONS", "/api/gate/unlock")[0], 405)

    def test_index_has_no_inline_script(self):
        html = self.get("/")[1].decode()
        import re
        for tag in re.findall(r"<script[^>]*>", html):
            self.assertIn("src=", tag)
        self.assertNotIn("onclick=", html)

    def test_host_header_must_be_exact(self):
        for host in ("evil.example", f"127.0.0.1:{self.port + 1}", "127.0.0.1", f"127.0.0.1:{self.port}.evil.com",
                     f"evil.com:{self.port}", ""):
            status, _, _ = self.get("/", headers={"Host": host})
            self.assertEqual(status, 403, host)
            status, _, _ = self.get("/api/gate/state", headers={"Host": host})
            self.assertEqual(status, 403, host)
        self.assertEqual(self.get("/", headers={"Host": f"localhost:{self.port}"})[0], 200)
        self.assertEqual(self.get("/", headers={"Host": f"127.0.0.1:{self.port}"})[0], 200)

    def test_origin_is_required_and_exact_on_posts(self):
        self.make_gui()
        body = {"passphrase": WEBUI_PASS}
        for origin in (None, "null", "http://evil.example", f"http://127.0.0.1:{self.port + 1}",
                       f"https://127.0.0.1:{self.port}", f"http://localhost:{self.port}"):
            # (localhost origin with a 127.0.0.1 Host is a mismatch too: the origin must be the server's own)
            status, _, _ = self.post("/api/gate/unlock", body, origin=origin, token=None)
            self.assertEqual(status, 403, origin)
        self.assertFalse(self.app.session_active)
        status, _, _ = self.post("/api/gate/unlock", body, token=None, headers={"Host": f"localhost:{self.port}"},
                                 origin=f"http://localhost:{self.port}")
        self.assertEqual(status, 200)

    def test_json_content_type_and_body_limits(self):
        status, _, _ = self.post("/api/gate/unlock", token=None, headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        status, _, _ = self.post("/api/gate/unlock", token=None, headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 415)
        status, _, _ = self.post("/api/gate/unlock", token=None, raw_body="[1,2]")
        self.assertEqual(status, 400)
        status, _, _ = self.post("/api/gate/unlock", token=None, raw_body="{not json")
        self.assertEqual(status, 400)
        status, _, _ = self.post("/api/gate/unlock", token=None, headers={"Content-Length": str(web.MAX_BODY_BYTES + 1)},
                                 raw_body="{}")
        self.assertEqual(status, 413)

    def test_static_allowlist_and_traversal(self):
        for path in ("/../../../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/app.js/../../__init__.py",
                     "//etc/passwd", "/web.py", "/webui/", "/webui/app.js", "/index.html", "/.", "/app.js%00.py",
                     "/..%2f..%2fetc%2fpasswd", "/static/../app.js?x=1", "/app.js/"):
            status, body, _ = self.get(path)
            self.assertIn(status, (401, 404), path)
        self.assertEqual(set(web.STATIC_FILES), {"/", "/app.js", "/logo.js", "/passkey.js", "/style.css", "/favicon.svg", "/pdf.min.mjs",
                                                      "/pdf.worker.min.mjs"})
        self.first_run()
        for path in ("/../../../../etc/passwd", "/webui/app.js", "/index.html", "/web.py", "/app.js/"):
            status, body, _ = self.get(path)
            self.assertEqual(status, 404, path)
            self.assertNotIn(b"root:", body if isinstance(body, bytes) else b"")
        self.assertEqual(self.get("/app.js?v=1")[0], 200)

    def test_token_is_compared_in_constant_time(self):
        self.first_run()
        with unittest.mock.patch.object(web.hmac, "compare_digest", wraps=web.hmac.compare_digest) as spy:
            self.assertEqual(self.get("/api/session.state")[0], 200)
            self.assertEqual(self.get("/api/session.state", token="x" * 43)[0], 401)
        self.assertEqual(spy.call_count, 2)
        # a token in the URL is worth nothing
        self.assertEqual(self.get(f"/api/session.state?token={self.token}", token=None)[0], 401)
        # only the Bearer scheme is accepted
        self.assertEqual(self.get("/api/session.state", token=None, headers={"Authorization": self.token})[0], 401)

    def test_logs_hold_method_names_and_codes_but_no_params_or_token(self):
        self.first_run()
        made = self.ok("/api/luggage.create", {"path": os.path.join(self.root, "secret-name.lug"), "kind": "password",
                                               "passphrase": "SUPER-SECRET-PASSPHRASE-1"})
        self.ok("/api/secrets.set", {"luggage": made["luggage"], "name": "n", "text": "TOP-SECRET-VALUE"})
        log = self.app._log.getvalue()
        self.assertIn("luggage.create ok", log)
        for needle in ("SUPER-SECRET", "TOP-SECRET", self.token, WEBUI_PASS):
            self.assertNotIn(needle, log)

    def test_second_unlock_while_a_session_is_active_is_refused(self):
        self.first_run()
        status, reply = self.unlock()
        self.assertEqual(status, 409)
        self.assertEqual(reply["error"]["code"], "session_active")

    def test_lock_and_idle_expiry_close_everything(self):
        self.first_run()
        path = self.make_luggage()
        lug = self.open_id(path)
        self.ok("/api/secrets.set", {"luggage": lug, "name": "a", "text": "b"})
        self.clock.t += 299
        self.assertEqual(self.get("/api/session.state")[0], 200)       # activity renews it
        self.clock.t += 299
        self.assertEqual(self.get("/api/session.state")[0], 200)
        self.clock.t += 301
        self.assertEqual(self.get("/api/session.state")[0], 401)
        self.assertIsNone(self.app.token)
        # the luggage was closed with its data kept, and the web UI luggage is locked again
        status, reply = self.unlock()
        self.assertEqual(status, 200)
        lug = self.open_id(path)
        self.assertEqual(self.ok("/api/secrets.get", {"luggage": lug, "name": "a"}), "b")
        self.ok("/api/session.lock")
        self.assertEqual(self.get("/api/session.state")[0], 401)
        self.assertEqual(self.get("/api/gate/state")[1]["result"]["state"], "locked")

    def test_events_poll_is_not_session_activity(self):
        self.first_run()
        self.clock.t += 200
        self.get("/api/events?after=0&wait=0")
        self.clock.t += 200
        self.assertEqual(self.get("/api/session.state")[0], 401)


class TestThrottle(unittest.TestCase):
    def test_delays_grow_lockout_and_reset(self):
        clock = FakeClock()
        t = web.Throttle(clock)
        self.assertEqual(t.retry_after(), 0)
        delays = []
        for _ in range(9):
            t.failure()
            delays.append(t.retry_after())
            clock.t += t.retry_after()
            self.assertEqual(t.retry_after(), 0)
        self.assertEqual(delays, [1, 2, 4, 8, 16, 30, 30, 30, 30])
        t.failure()                                         # the 10th wrong attempt
        self.assertEqual(t.retry_after(), 900)
        self.assertTrue(t.locked_out)
        clock.t += 899
        self.assertEqual(t.retry_after(), 1)
        clock.t += 1
        self.assertEqual(t.retry_after(), 0)
        for _ in range(10):
            t.failure()
            clock.t += t.retry_after()
        self.assertEqual(t.lockouts, 2)
        t.failure()
        t.success()
        self.assertEqual((t.streak, t.lockouts, t.retry_after(), t.locked_out), (0, 0, 0, False))


class TestUnlockThrottleOverHttp(Base):
    def setUp(self):
        super().setUp()
        self.first_run()
        self.post("/api/session.lock")
        self.token = None

    def test_wrong_passphrase_is_throttled_even_for_the_right_one(self):
        status, reply = self.unlock("wrong wrong wrong 1")
        self.assertEqual((status, reply["error"]["code"], reply["error"]["retry_after"]), (401, "wrong_passphrase", 1))
        status, reply = self.unlock()                      # right one, too soon: not even tried
        self.assertEqual((status, reply["error"]["code"]), (429, "throttled"))
        self.assertEqual(self.get("/api/gate/state")[1]["result"]["retry_after"], 1)
        self.clock.t += 1
        status, reply = self.unlock("wrong wrong wrong 2")
        self.assertEqual(reply["error"]["retry_after"], 2)
        self.clock.t += 2
        status, reply = self.unlock()
        self.assertEqual(status, 200)
        # success resets the counter
        self.post("/api/session.lock")
        status, reply = self.unlock("wrong wrong wrong 3")
        self.assertEqual(reply["error"]["retry_after"], 1)

    def test_lockout_after_ten_wrong_attempts_and_client_values_do_not_matter(self):
        for i in range(10):
            self.clock.t += 40
            # the client's Host spelling, Origin and made-up headers do not give a fresh budget
            headers = {"X-Forwarded-For": f"10.0.0.{i}", "Host": f"localhost:{self.port}" if i % 2 else f"127.0.0.1:{self.port}"}
            origin = f"http://{headers['Host']}"
            status, reply, _ = self.post("/api/gate/unlock", {"passphrase": "wrong wrong wrong 9"}, token=None,
                                         headers=headers, origin=origin)
            self.assertEqual(status, 401)
        status, reply = self.unlock()
        self.assertEqual((status, reply["error"]["code"]), (429, "locked_out"))
        self.assertEqual(reply["error"]["retry_after"], 900)
        self.clock.t += 901
        self.assertEqual(self.unlock()[0], 200)


class TestSessionAndRecents(Base):
    def setUp(self):
        super().setUp()
        self.first_run()

    def test_open_create_list_edit_a_secret_end_to_end(self):
        path = os.path.join(self.root, "new.lug")
        summary = self.ok("/api/luggage.create", {"path": path, "kind": "password", "passphrase": PASS})
        self.assertEqual(summary["name"], "new.lug")
        lug = {"luggage": summary["luggage"]}
        self.assertEqual(self.ok("/api/secrets.list", lug), [])
        self.ok("/api/secrets.set", dict(lug, name="bank", text="user: me\npass: s3cret"))
        self.assertEqual([s["name"] for s in self.ok("/api/secrets.list", lug)], ["bank"])
        self.assertEqual(self.ok("/api/secrets.get", dict(lug, name="bank")), "user: me\npass: s3cret")
        self.ok("/api/secrets.rename", dict(lug, name="bank", new_name="bank2"))
        self.ok("/api/luggage.close", lug)
        status, reply, _ = self.post("/api/luggage.open", {"path": path, "passphrase": "nope nope nope 1"})
        self.assertEqual((status, reply["error"]["code"]), (400, "wrong_passphrase"))
        lug = {"luggage": self.open_id(path)}
        self.assertEqual(self.ok("/api/secrets.get", dict(lug, name="bank2")), "user: me\npass: s3cret")
        status, reply, _ = self.post("/api/secrets.get", dict(lug, name="missing"))
        self.assertEqual((status, reply["error"]["code"]), (404, "not_found"))
        status, reply, _ = self.post("/api/secrets.list", dict(lug, bogus=1))
        self.assertEqual(reply["error"]["code"], "bad_params")
        self.assertEqual(self.post("/api/nothing.here")[0], 404)

    def test_files_roundtrip_and_extraction_never_overwrites(self):
        path = self.make_luggage()
        lug = {"luggage": self.open_id(path)}
        source = os.path.join(self.root, "in.txt")
        open(source, "w").write("hello")
        self.ok("/api/files.import", dict(lug, disk_path=source, virtual_path="/docs/in.txt"))
        self.assertEqual(self.ok("/api/files.view", dict(lug, virtual_path="/docs/in.txt"))["text"], "hello")
        out = os.path.join(self.root, "out.txt")
        self.ok("/api/files.extract", dict(lug, virtual_path="/docs/in.txt", disk_path=out))
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o600)
        status, reply, _ = self.post("/api/files.extract", dict(lug, virtual_path="/docs/in.txt", disk_path=out))
        self.assertEqual((status, reply["error"]["code"]), (409, "exists"))

    def test_recents_add_pin_delete_persist_inside_the_webui_luggage(self):
        a, b = self.make_luggage("a.lug"), self.make_luggage("b.lug")
        times = iter(range(100, 200))
        self.app.wall_clock = lambda: next(times)
        self.ok("/api/luggage.close", {"luggage": self.open_id(a)})
        self.ok("/api/luggage.close", {"luggage": self.open_id(b)})
        listing = self.ok("/api/browser.list", verb="GET")
        self.assertEqual([r["path"] for r in listing["recents"]], [b, a])        # most recent first
        self.ok("/api/recents.pin", {"path": a, "pinned": True})
        self.assertEqual([(r["path"], r["pinned"]) for r in self.ok("/api/browser.list", verb="GET")["recents"]],
                         [(a, True), (b, False)])
        # a failed open does not count; opening again refreshes the time
        self.post("/api/luggage.open", {"path": self.make_luggage("c.lug"), "passphrase": "wrong wrong wrong 1"})
        self.assertEqual(len(self.ok("/api/browser.list", verb="GET")["recents"]), 2)
        # survives lock / unlock
        self.ok("/api/session.lock")
        self.clock.t += 10
        self.assertEqual(self.unlock()[0], 200)
        self.assertEqual([(r["path"], r["pinned"]) for r in self.ok("/api/browser.list", verb="GET")["recents"]],
                         [(a, True), (b, False)])
        self.ok("/api/recents.delete", {"path": a})
        self.assertEqual([r["path"] for r in self.ok("/api/browser.list", verb="GET")["recents"]], [b])
        # the list lives in the web UI luggage and holds no secret values
        self.ok("/api/session.lock")
        self.assertNotIn(b.encode(), open(self.webui_path, "rb").read())      # encrypted at rest

    def test_reloading_the_page_closes_the_open_luggage(self):
        """F5: the page, which kept its session token in sessionStorage, tells the server (session.fresh) that it forgot
        its luggage. Loading / itself changes nothing."""
        path = self.make_luggage("a.lug")
        lug = self.open_id(path)
        self.assertEqual(self.ok("/api/luggage.info", {"path": path})["name"], "a.lug")
        self.assertEqual(self.get("/")[0], 200)                       # the page is served ...
        self.assertEqual(self.ok("/api/secrets.list", {"luggage": lug}), [])        # ... and the luggage is still open
        self.assertEqual(self.ok("/api/session.fresh", {}), {})       # the page announces itself
        self.assertEqual(self.post("/api/secrets.list", {"luggage": lug})[1]["error"]["code"], "unknown_luggage")
        # it can be opened again straight away, and the GUI session is still valid
        self.assertEqual(self.ok("/api/luggage.open", {"path": path, "passphrase": PASS})["name"], "a.lug")

    def test_nobody_without_the_token_can_close_the_open_luggage(self):
        """GET / is public: any web page can make a browser send it (<img src=http://localhost:PORT/>, a link, an
        iframe), with any Sec-Fetch headers. None of that, and no tokenless call, closes the user's luggage."""
        path = self.make_luggage("a.lug")
        lug = {"luggage": self.open_id(path)}
        for headers in ({}, {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image", "Sec-Fetch-Mode": "no-cors"},
                        {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"},
                        {"Sec-Fetch-Site": "none", "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}):
            self.assertEqual(self.get("/", headers=headers, token=None)[0], 200, headers)
            self.assertEqual(self.ok("/api/secrets.list", lug), [], headers)        # still open
        status, reply, _ = self.post("/api/session.fresh", {}, token=None)
        self.assertEqual((status, reply["error"]["code"]), (401, "unauthorized"))
        status, reply, _ = self.post("/api/session.fresh", {}, token="not-the-token")
        self.assertEqual(status, 401)
        self.assertEqual(self.ok("/api/secrets.list", lug), [])

    def test_a_new_session_never_inherits_an_open_luggage(self):
        path = self.make_luggage("a.lug")
        lug = self.open_id(path)
        self.ok("/api/session.lock")
        self.clock.t += 10
        self.assertEqual(self.unlock()[0], 200)
        self.assertEqual(self.ok("/api/luggage.list"), [])
        self.assertEqual(self.post("/api/secrets.list", {"luggage": lug})[1]["error"]["code"], "unknown_luggage")

    def test_general_settings_persist_in_the_webui_luggage(self):
        self.assertEqual(self.ok("/api/settings.get", {}), {})
        self.assertEqual(self.ok("/api/settings.set", {"key": "idle_pause", "value": True}), {"idle_pause": True})
        status, reply, _ = self.post("/api/settings.set", {"key": "nonsense", "value": 1})
        self.assertEqual(status, 400)
        self.ok("/api/session.lock")
        self.clock.t += 10
        self.assertEqual(self.unlock()[0], 200)
        self.assertEqual(self.ok("/api/settings.get", {}), {"idle_pause": True})

    def test_layout_settings_are_checked_and_survive_a_lock_and_a_new_unlock(self):
        """The divider position, the list modes of the Secrets and Files tabs, the maximized state and the lock timer's
        on/off are all kept in the web UI luggage, so a new unlock (even on another browser) restores the same view."""
        thirds = (1 / 3, 2 / 3)
        self.assertEqual(self.ok("/api/settings.set", {"key": "column_split", "value": 0.5})["column_split"], 0.5)
        # outside the drag limits is clamped to them, never stored as is
        self.assertEqual(self.ok("/api/settings.set", {"key": "column_split", "value": 0.1})["column_split"], round(thirds[0], 4))
        self.assertEqual(self.ok("/api/settings.set", {"key": "column_split", "value": 0.9})["column_split"], round(thirds[1], 4))
        self.ok("/api/settings.set", {"key": "column_split", "value": 0.6})
        self.ok("/api/settings.set", {"key": "secrets_view", "value": "flat"})
        self.ok("/api/settings.set", {"key": "files_view", "value": "icons"})
        self.ok("/api/settings.set", {"key": "maximized", "value": True})
        self.ok("/api/settings.set", {"key": "idle_pause", "value": True})
        for key, value in (("column_split", "wide"), ("column_split", True), ("column_split", None), ("secrets_view", "icons"),
                           ("files_view", "flat"), ("files_view", 3), ("maximized", "yes"), ("idle_pause", 1)):
            status, reply, _ = self.post("/api/settings.set", {"key": key, "value": value})
            self.assertEqual((status, reply["error"]["code"]), (400, "bad_params"), (key, value))
        self.ok("/api/session.lock")
        self.clock.t += 10
        self.assertEqual(self.unlock()[0], 200)
        self.assertEqual(self.ok("/api/settings.get", {}), {
            "idle_pause": True, "column_split": 0.6, "secrets_view": "flat", "files_view": "icons", "maximized": True})

    def test_a_luggage_made_without_a_passphrase_is_remembered_as_such(self):
        path = os.path.join(self.root, "open.lug")
        status, reply, _ = self.post("/api/luggage.create", {"path": path, "kind": "none"})
        self.assertEqual((status, reply["error"]["code"], reply["error"]["word"]), (400, "confirmation_required", "OPEN"))
        self.assertIn("anyone who can read the file", reply["error"]["warning"].lower())   # a real luggage: the harsh wording
        made = self.ok("/api/luggage.create", {"path": path, "kind": "none", "confirm": "OPEN"})
        self.ok("/api/luggage.close", {"luggage": made["luggage"]})
        self.assertTrue(self.ok("/api/luggage.info", {"path": path})["empty_passphrase"])
        opened = self.ok("/api/luggage.open", {"path": path, "passphrase": ""})
        self.assertEqual(opened["name"], "open.lug")
        self.ok("/api/luggage.close", {"luggage": opened["luggage"]})
        other = self.make_luggage("normal.lug")
        self.ok("/api/luggage.close", {"luggage": self.open_id(other)})
        self.assertFalse(self.ok("/api/luggage.info", {"path": other})["empty_passphrase"])

    def test_browser_list_hides_vanished_recents_and_browsed_files_are_added(self):
        a = self.make_luggage("a.lug")
        b = self.make_luggage("b.lug")
        self.ok("/api/luggage.close", {"luggage": self.open_id(a)})
        listing = self.ok("/api/browser.list", verb="GET")
        self.assertEqual(listing["home"], os.path.expanduser("~"))
        self.assertEqual([r["path"] for r in listing["recents"]], [a])
        self.assertEqual(self.ok("/api/recents.add", {"path": b})["path"], b)       # browsed: listed without opening
        self.assertEqual(sorted(r["path"] for r in self.ok("/api/browser.list", verb="GET")["recents"]), sorted([a, b]))
        status, reply, _ = self.post("/api/recents.add", {"path": os.path.join(self.root, "nope.lug")})
        self.assertEqual(status, 404)
        os.remove(a)
        self.assertEqual([r["path"] for r in self.ok("/api/browser.list", verb="GET")["recents"]], [b])   # gone: hidden

    def test_browser_lists_lug_files_under_the_root(self):
        self.make_luggage("one.lug")
        self.make_luggage("sub/dir/two.lug")
        open(os.path.join(self.root, "notes.txt"), "w").write("x")
        names = sorted(f["name"] for f in self.ok("/api/browser.list", verb="GET")["found"])
        self.assertEqual(names, ["one.lug", "two.lug"])

    def test_disk_text_helpers(self):
        target = os.path.join(self.root, "sig.json")
        self.ok("/api/disk.write_text", {"path": target, "text": "{}"})
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
        status, reply, _ = self.post("/api/disk.write_text", {"path": target, "text": "other"})
        self.assertEqual((status, reply["error"]["code"]), (409, "exists"))
        self.ok("/api/disk.write_text", {"path": target, "text": "new", "overwrite": True})
        self.assertEqual(self.ok("/api/disk.read_text", {"path": target})["text"], "new")

    def test_a_write_to_a_client_path_never_goes_through_a_symbolic_link(self):
        """disk.write_text, files.extract and sign.sign write where the user said. A symbolic link planted at that path
        (another local user in a shared directory, say) must not redirect the plaintext, with or without overwrite: the
        first call writes nothing and answers 'symlink' with the real path; a second call AT that real path works."""
        victim = os.path.join(self.root, "victim.txt")
        with open(victim, "w") as f:
            f.write("keep me")
        link = os.path.join(self.root, "link.txt")
        os.symlink(victim, link)
        missing = os.path.join(self.root, "created-through-link.txt")
        dangling = os.path.join(self.root, "dangling.txt")
        os.symlink(missing, dangling)
        for overwrite in (False, True):
            for target, real in ((link, victim), (dangling, missing)):
                status, reply, _ = self.post("/api/disk.write_text", {"path": target, "text": "x", "overwrite": overwrite})
                self.assertEqual((status, reply["error"]["code"]), (400, "symlink"), reply)
                self.assertEqual(reply["error"]["resolved"], os.path.realpath(real))
        self.assertEqual(open(victim).read(), "keep me")
        self.assertFalse(os.path.exists(missing))
        # the retry at the resolved path: an ordinary write (refused if it exists and overwrite is off)
        self.ok("/api/disk.write_text", {"path": missing, "text": "fresh"})
        self.assertEqual(open(missing).read(), "fresh")
        self.assertEqual(self.post("/api/disk.write_text", {"path": victim, "text": "x"})[1]["error"]["code"], "exists")
        self.ok("/api/disk.write_text", {"path": victim, "text": "now", "overwrite": True})
        self.assertEqual(open(victim).read(), "now")
        # the same for a file extracted from a luggage
        with open(victim, "w") as f:
            f.write("keep me")
        os.remove(missing)
        path = self.make_luggage("a.lug")
        lug = {"luggage": self.open_id(path)}
        source = os.path.join(self.root, "in.txt")
        with open(source, "w") as f:
            f.write("secret text")
        self.ok("/api/files.import", dict(lug, disk_path=source, virtual_path="/"))
        for overwrite in (False, True):
            for target, real in ((link, victim), (dangling, missing)):
                status, reply, _ = self.post("/api/files.extract", dict(lug, virtual_path="/in.txt", disk_path=target,
                                                                        overwrite=overwrite))
                self.assertEqual((status, reply["error"]["code"]), (400, "symlink"), reply)
                self.assertEqual(reply["error"]["resolved"], os.path.realpath(real))
        self.assertEqual(open(victim).read(), "keep me")
        self.assertFalse(os.path.exists(missing))
        self.ok("/api/files.extract", dict(lug, virtual_path="/in.txt", disk_path=missing))
        self.assertEqual(open(missing).read(), "secret text")
        # a symbolic link INSIDE a folder being extracted cannot be offered as a retry (the folder was the destination)
        self.ok("/api/files.mkdir", dict(lug, virtual_path="/d"))
        self.ok("/api/files.import", dict(lug, disk_path=source, virtual_path="/d/in.txt"))
        out = os.path.join(self.root, "outdir")
        os.makedirs(os.path.join(out, "d"))
        os.symlink(victim, os.path.join(out, "d", "in.txt"))
        status, reply, _ = self.post("/api/files.extract", dict(lug, virtual_path="/d", disk_path=out, overwrite=True))
        self.assertEqual(reply["error"]["code"], "io_error", reply)
        self.assertEqual(open(victim).read(), "keep me")

    def test_a_link_planted_between_the_check_and_the_open_is_still_refused(self):
        """The check and the open are not atomic by themselves: O_NOFOLLOW (and O_EXCL) close the window."""
        from unittest import mock
        from cryptoluggage.luggage import open_plaintext_for_write, SymlinkRefusedError
        victim = os.path.join(self.root, "victim2.txt")
        with open(victim, "w") as f:
            f.write("keep me")
        for overwrite in (False, True):
            target = os.path.join(self.root, f"swapped-{overwrite}.txt")
            os.symlink(victim, target)
            with mock.patch("cryptoluggage.luggage.os.path.islink", return_value=False):      # the "check" saw no link
                with self.assertRaises(SymlinkRefusedError):
                    open_plaintext_for_write(target, overwrite=overwrite)
        self.assertEqual(open(victim).read(), "keep me")

    def test_an_old_manager_lug_is_renamed_to_webui_lug(self):
        old = os.path.join(os.path.dirname(self.webui_path), "manager.lug")
        self.ok("/api/session.lock")
        os.remove(self.webui_path)                  # an install from before the rename has only the old name
        with open(old, "wb") as f:
            f.write(b"stand-in for an existing luggage")
        with unittest.mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(self.dir, "elsewhere")}):
            app = web.App(port=free_port(), root=self.root, clock=self.clock, log=io.StringIO())
            self.addCleanup(app.shutdown)
        self.assertEqual(app.webui_path, self.webui_path)
        self.assertFalse(os.path.exists(old))
        with open(self.webui_path, "rb") as f:
            self.assertEqual(f.read(), b"stand-in for an existing luggage")

    def test_choose_file_uses_the_system_chooser_and_reports_cancel(self):
        chosen = os.path.join(self.root, "a.lug")

        def fake_run(command, **kwargs):
            self.last_command = command
            return unittest.mock.Mock(returncode=0, stdout=chosen + "\n")
        with unittest.mock.patch.object(web.shutil, "which", side_effect=lambda n: "/usr/bin/" + n if n == "zenity" else None), \
             unittest.mock.patch.object(web.subprocess, "run", side_effect=fake_run):
            self.assertEqual(self.ok("/api/disk.choose_file", {"start": self.root}), {"path": chosen})
        self.assertEqual(self.last_command[0], "zenity")
        self.assertTrue(any("*.lug" in part for part in self.last_command))            # the *.lug filter
        self.assertTrue(any("All files" in part for part in self.last_command))        # and everything
        with unittest.mock.patch.object(web.shutil, "which", side_effect=lambda n: "/usr/bin/" + n if n == "zenity" else None), \
             unittest.mock.patch.object(web.subprocess, "run",
                                        return_value=unittest.mock.Mock(returncode=1, stdout="")):
            self.assertEqual(self.ok("/api/disk.choose_file", {}), {"path": None})        # cancelled

    def test_choose_folder_asks_only_for_a_folder(self):
        folder = os.path.join(self.root, "somewhere")

        def fake_run(command, **kwargs):
            self.last_command = command
            return unittest.mock.Mock(returncode=0, stdout=folder + "\n")
        with unittest.mock.patch.object(web.shutil, "which", side_effect=lambda n: "/usr/bin/" + n if n == "zenity" else None), \
             unittest.mock.patch.object(web.subprocess, "run", side_effect=fake_run):
            self.assertEqual(self.ok("/api/disk.choose_folder", {"start": self.root}), {"path": folder})
        self.assertIn("--directory", self.last_command)                           # a folder: no "overwrite?" can come up
        self.assertNotIn("--save", self.last_command)

    def test_choose_file_can_be_a_save_as_dialog_that_confirms_overwriting(self):
        target = os.path.join(self.root, "out.txt")

        def fake_run(command, **kwargs):
            self.last_command = command
            return unittest.mock.Mock(returncode=0, stdout=target + "\n")
        with unittest.mock.patch.object(web.shutil, "which", side_effect=lambda n: "/usr/bin/" + n if n == "zenity" else None), \
             unittest.mock.patch.object(web.subprocess, "run", side_effect=fake_run):
            self.assertEqual(self.ok("/api/disk.choose_file", {"start": self.root, "save_name": "out.txt", "title": "Extract"}),
                             {"path": target})
        self.assertIn("--save", self.last_command)
        self.assertIn("--confirm-overwrite", self.last_command)
        self.assertNotIn("--directory", self.last_command)
        self.assertIn("--filename=" + self.root + "/out.txt", self.last_command)

    def test_check_new_accepts_a_free_name_and_refuses_duplicates(self):
        taken = self.make_luggage("taken.lug")
        free = self.ok("/api/disk.check_new", {"folder": self.root, "name": "fresh"})
        self.assertEqual((free["ok"], free["path"]), (True, os.path.join(self.root, "fresh")))     # as typed: no .lug is added
        self.assertTrue(free["suggest_extension"])                                              # only a hint to offer it
        self.assertFalse(self.ok("/api/disk.check_new", {"folder": self.root, "name": "fresh.lug"})["suggest_extension"])
        dup = self.ok("/api/disk.check_new", {"folder": self.root, "name": "taken.lug"})
        self.assertFalse(dup["ok"])
        self.assertIn("already exists", dup["reason"])
        self.assertFalse(self.ok("/api/disk.check_new", {"folder": os.path.join(self.root, "nope"), "name": "a"})["ok"])
        self.assertFalse(self.ok("/api/disk.check_new", {"folder": self.root, "name": "a/b"})["ok"])
        self.assertEqual(self.ok("/api/disk.check_new", {"folder": "", "name": "a"}), {"ok": False, "path": None, "reason": ""})
        self.assertTrue(os.path.exists(taken))

    def test_choose_file_without_any_chooser_says_so(self):
        with unittest.mock.patch.object(web.shutil, "which", return_value=None), \
             unittest.mock.patch.object(web.subprocess, "run", side_effect=OSError("no tk")):
            status, reply, _ = self.post("/api/disk.choose_file", {})
        self.assertEqual(reply["error"]["code"], "no_chooser")

    def test_luggage_info_needs_a_session_but_no_passphrase(self):
        path = self.make_luggage()
        info = self.ok("/api/luggage.info", {"path": path})
        self.assertTrue(info["has_passphrase"])


class TestFindLuggages(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-find-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.root = os.path.join(self.dir, "root")
        self.outside = os.path.join(self.dir, "outside")
        os.makedirs(self.root)
        os.makedirs(self.outside)

    def touch(self, *parts):
        path = os.path.join(*parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "wb").write(b"x")
        return path

    def test_symlinks_cannot_leave_the_root_or_loop(self):
        self.touch(self.root, "ok.lug")
        self.touch(self.root, "deep", "ok2.lug")
        secret = self.touch(self.outside, "elsewhere.lug")
        os.symlink(self.outside, os.path.join(self.root, "dirlink"))               # directory escape
        os.symlink(secret, os.path.join(self.root, "filelink.lug"))                # file escape
        os.symlink(self.root, os.path.join(self.root, "deep", "loop"))              # loop
        os.symlink(os.path.join(self.root, "ok.lug"), os.path.join(self.root, "inside-link.lug"))
        os.symlink("/nonexistent", os.path.join(self.root, "dangling.lug"))
        names = sorted(f["path"][len(self.root) + 1:] for f in web.find_luggages(self.root))
        self.assertEqual(names, ["deep/ok2.lug", "inside-link.lug", "ok.lug"])

    def test_root_given_as_a_symlink_still_works_but_stays_inside(self):
        self.touch(self.root, "ok.lug")
        link = os.path.join(self.dir, "rootlink")
        os.symlink(self.root, link)
        self.assertEqual([f["name"] for f in web.find_luggages(link)], ["ok.lug"])

    def test_depth_count_and_unreadable_directories_are_bounded(self):
        for i in range(8):
            self.touch(self.root, *(["d"] * i), "x.lug")
        found = web.find_luggages(self.root, max_depth=3)
        self.assertEqual(len(found), 4)
        for i in range(30):
            self.touch(self.root, f"many{i}.lug")
        self.assertEqual(len(web.find_luggages(self.root, max_results=10)), 10)
        locked = os.path.join(self.root, "locked")
        os.makedirs(locked)
        self.touch(locked, "hidden.lug")
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o700)
        names = {f["name"] for f in web.find_luggages(self.root)}
        if os.getuid() != 0:
            self.assertNotIn("hidden.lug", names)


class TestPortAndLifecycle(unittest.TestCase):
    def test_port_busy_prints_one_clear_line_and_exits(self):
        with socket.socket() as busy, tempfile.TemporaryDirectory() as directory:
            busy.bind(("127.0.0.1", 0))
            busy.listen(1)
            port = busy.getsockname()[1]
            path = os.path.join(directory, "m.lug")             # a GUI that is set up: else the set-up comes first
            _fast_create_new(path, bytearray(b"x")).close()
            out = io.StringIO()
            with unittest.mock.patch("sys.stdout", out):
                code = web.main(["--no-browser"], port=port, webui_path=path)
        self.assertEqual(code, 1)
        text = out.getvalue().strip()
        self.assertEqual(len(text.splitlines()), 1)
        self.assertIn(f"Port {port}", text)

    def test_default_port_and_binding_are_the_decided_ones(self):
        self.assertEqual(web.DEFAULT_PORT, 10099)
        self.assertEqual(web.HOST, "127.0.0.1")
        app = web.App()
        self.assertEqual(app.allowed_hosts, ("127.0.0.1:10099", "localhost:10099"))

    def test_bad_arguments(self):
        out = io.StringIO()
        with unittest.mock.patch("sys.stdout", out):
            self.assertEqual(web.main(["--bogus"]), 2)
            self.assertEqual(web.main(["a.lug", "b.lug"]), 2)

    def test_server_idle_timeout_flag(self):
        clock = FakeClock()
        app = web.App(port=1, clock=clock, server_idle=60, log=io.StringIO())
        self.assertFalse(app.should_stop())
        clock.t += 61
        self.assertTrue(app.should_stop())

    def test_main_serves_and_stops_on_keyboard_interrupt(self):
        port = free_port()
        directory = tempfile.mkdtemp(prefix="cl-web-main-")
        self.addCleanup(shutil.rmtree, directory, True)
        _fast_create_new(os.path.join(directory, "m.lug"), bytearray(b"x")).close()
        out = io.StringIO()
        real = web.WebServer.serve_forever

        def interrupted(self_, *a, **k):
            raise KeyboardInterrupt
        with unittest.mock.patch("sys.stdout", out), \
                unittest.mock.patch.object(web.WebServer, "serve_forever", interrupted):
            code = web.main(["--no-browser"], port=port, webui_path=os.path.join(directory, "m.lug"))
        self.assertEqual(code, 0)
        self.assertIn(f"http://localhost:{port}/", out.getvalue())
        # the port is free again
        with socket.socket() as s:
            s.bind(("127.0.0.1", port))


class TestHardwareWebui(Base):
    """The web UI luggage protected by a (software) FIDO2 key: prompts arrive as events."""

    def start(self, **kwargs):
        self.device = FakeCtap2Device(product_name="Fake Key", pin="1234")
        super().start(fido2_device=self.device, **kwargs)

    def wait_event(self, name, path="/api/gate/events", after=0):
        for _ in range(100):
            status, reply, _ = self.get(f"{path}?after={after}&wait=1")
            for event in reply["result"]["events"]:
                if event["event"] == name:
                    return event
        self.fail(f"no {name} event")

    def make_key_gui(self):
        """A GUI luggage that opens with the software key and its PIN, made the way `cl create --fido2-pin` makes one."""
        from cryptoluggage import serve
        os.makedirs(os.path.dirname(self.webui_path), mode=0o700, exist_ok=True)
        server = serve.Server(None, None, fido2_device=self.device, log=io.StringIO())
        server.emit = lambda event: None
        server.luggage_create(self.webui_path, "fido2-pin", pin="1234")
        server._close_luggage()

    def test_unlock_with_a_pin_key_through_events(self):
        results = {}

        def run(path, body, key):
            results[key] = self.post(path, body, token=None)
        self.make_key_gui()
        self.assertEqual(self.get("/api/gate/state")[1]["result"]["webui"]["pin_likely"], True)
        thread = threading.Thread(target=run, args=("/api/gate/unlock", {"method": "fido2"}, "unlock"))
        thread.start()
        self.wait_event("pin_required")
        self.assertEqual(self.post("/api/gate/provide", {"kind": "pin", "value": "1234"}, token=None)[0], 200)
        thread.join(60)
        self.assertEqual(results["unlock"][0], 200, results["unlock"][1])

    def pin_prompts(self):
        """Run a body that returns the PIN-prompt count: how many times the server waited for a PIN."""
        from cryptoluggage import serve
        calls = []
        original = serve.Server.wait_for

        def spy(server, kind, event):
            calls.append(kind)
            return original(server, kind, event)
        return calls, unittest.mock.patch.object(serve.Server, "wait_for", spy)

    def test_a_pin_typed_up_front_is_never_asked_for_again(self):
        self.make_key_gui()
        calls, patch = self.pin_prompts()
        with patch:
            status, reply = self.unlock_with({"method": "fido2", "pin": "1234"})
            self.assertEqual(status, 200, reply)
            self.assertNotIn("pin", calls)                                 # not a single PIN prompt

    def test_without_a_pin_up_front_it_is_asked_exactly_once(self):
        self.make_key_gui()
        calls, patch = self.pin_prompts()
        results = {}
        with patch:
            thread = threading.Thread(target=lambda: results.update(
                unlock=self.post("/api/gate/unlock", {"method": "fido2"}, token=None)))
            thread.start()
            self.wait_event("pin_required")
            self.post("/api/gate/provide", {"kind": "pin", "value": "1234"}, token=None)
            thread.join(60)
            self.assertEqual(results["unlock"][0], 200, results["unlock"][1])
            self.assertEqual(calls.count("pin"), 1)

    def create_with_a_pin_key_in_the_session(self, **extra):
        """`luggage.create` of a hardware-only luggage through the web session: (path, the thread, its results)."""
        path, results = os.path.join(self.root, "hardware.lug"), {}
        body = dict({"path": path, "kind": "fido2-pin"}, **extra)
        thread = threading.Thread(target=lambda: results.update(create=self.post("/api/luggage.create", body)),
                                  daemon=True)
        thread.start()
        return path, thread, results

    def assert_created_with_pin_prompts(self, expected, calls, thread, results):
        """Fails at the first PIN prompt too many, which would otherwise leave the creation waiting for an answer."""
        deadline = time.monotonic() + 60
        while thread.is_alive() and calls.count("pin") <= expected and time.monotonic() < deadline:
            thread.join(0.2)
        self.assertEqual(calls.count("pin"), expected, "PIN prompts")
        self.assertEqual(results["create"][0], 200, results["create"][1])

    def test_a_hardware_creation_asks_for_the_pin_exactly_once(self):
        """One PIN for the whole of it: credential, its check, the enrolment and the reopening that verifies it."""
        self.first_run()
        calls, patch = self.pin_prompts()
        with patch:
            path, thread, results = self.create_with_a_pin_key_in_the_session()
            event = self.wait_event("pin_required", path="/api/events")
            self.assertEqual(self.post("/api/luggage.provide", {"kind": "pin", "value": "1234", "luggage": event["luggage"],
                                                               "prompt": event["prompt"]})[0], 200)
            self.assert_created_with_pin_prompts(1, calls, thread, results)
        made = results["create"][1]["result"]["luggage"]
        self.assertEqual(made, event["luggage"])
        self.assertEqual([slot["type"] for slot in self.ok("/api/keys.list", {"luggage": made})["slots"]], ["fido2-pin"])
        self.assertTrue(os.path.isfile(path))

    def test_a_hardware_creation_with_the_pin_typed_up_front_never_asks(self):
        self.first_run()
        calls, patch = self.pin_prompts()
        with patch:
            _, thread, results = self.create_with_a_pin_key_in_the_session(pin="1234")
            self.assert_created_with_pin_prompts(0, calls, thread, results)

    def test_a_missing_key_is_not_a_wrong_attempt(self):
        self.make_key_gui()
        # the key is unplugged: the server says so, and the throttle does not count it
        from cryptoluggage import fido2_keyslot
        with unittest.mock.patch.object(fido2_keyslot.Fido2Factor, "info", side_effect=fido2_keyslot.KeyslotError("No FIDO2 security key found.")):
            for _ in range(4):
                status, reply = self.unlock_with({"method": "fido2", "pin": "1234"})
                self.assertEqual((status, reply["error"]["code"]), (400, "no_key"))
        self.assertEqual(self.app.throttle.retry_after(), 0)
        self.assertEqual(self.unlock_with({"method": "fido2", "pin": "1234"})[0], 200)       # and it still opens afterwards

    def unlock_with(self, body):
        status, reply, _ = self.post("/api/gate/unlock", body, token=None)
        if status == 200:
            self.token = reply["result"]["token"]
        return status, reply


class TestStatPaths(unittest.TestCase):
    def test_files_folders_missing_and_links(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "dir", "sub"))
            for name, size in (("a.txt", 3), ("dir/b.bin", 10), ("dir/sub/c", 5)):
                with open(os.path.join(d, name), "wb") as handle:
                    handle.write(b"x" * size)
            os.symlink(os.path.join(d, "dir"), os.path.join(d, "link"))
            r = web.stat_paths([os.path.join(d, "a.txt"), os.path.join(d, "dir"), os.path.join(d, "nope"),
                                os.path.join(d, "link")])
            kinds = [item["kind"] for item in r["items"]]
            self.assertEqual(kinds, ["file", "dir", "missing", "file"])           # a link counts as itself
            folder = r["items"][1]
            self.assertEqual((folder["size"], folder["files"]), (15, 2))
            self.assertEqual(folder["entries"], ["sub/", "b.bin", "sub/c"])
            self.assertEqual(r["total_files"], 4)
            self.assertFalse(r["truncated"])
        with self.assertRaises(web.ServeError):
            web.stat_paths("not a list")


class TestReset(Base):
    """/api/gate/reset deletes the web UI luggage: only for the holder of the current session token."""

    def content(self):
        with open(self.webui_path, "rb") as handle:
            return handle.read()

    def assert_refused(self, case, **kw):
        before = self.content()
        for body in ({"confirm": True}, {}, {"confirm": True, "token": self.token}):
            status, reply, _ = self.post("/api/gate/reset", body, **kw)
            self.assertEqual((status, reply["error"]["code"]), (401, "unauthorized"), (case, body, reply))
        self.assertEqual(self.get("/api/gate/reset", **kw)[0], 401, case)
        self.assertEqual(self.content(), before, case)
        self.assertEqual(self.get("/api/gate/state", token=None)[1]["result"]["state"], "locked", case)

    def test_refused_while_locked_whatever_the_request_carries(self):
        stale = self.first_run()["token"]
        self.ok("/api/session.lock", {})
        self.assert_refused("no token", token=None)
        self.assert_refused("a made-up token", token="not-the-token")
        self.assert_refused("the token of the locked session", token=stale)
        self.assert_refused("an empty bearer", token=None, headers={"Authorization": "Bearer "})
        self.assert_refused("another scheme", token=None, headers={"Authorization": "Basic " + stale})
        self.assertEqual(self.app.throttle.retry_after(), 0)
        self.assertEqual(self.unlock()[0], 200)

    def test_refused_for_an_expired_token(self):
        expired = self.first_run()["token"]
        self.clock.t += 301
        self.assert_refused("expired", token=expired)
        self.assertFalse(self.app.session_active)

    def test_somebody_elses_session_is_not_enough(self):
        old = self.first_run()["token"]
        self.ok("/api/session.lock", {})
        self.assertEqual(self.unlock()[0], 200)
        current = self.token
        for case, token in (("no token", None), ("a wrong token", "x" * 43), ("an earlier session's token", old)):
            self.assert_refused(case, token=token)
        self.token = current
        self.ok("/api/browser.list", verb="GET")                    # the session is untouched

    def test_the_method_itself_checks_the_token_not_only_the_http_layer(self):
        old = self.first_run()["token"]
        self.ok("/api/session.lock", {})
        for token in (None, "", "nope", old):
            status, reply = self.app.gate_reset(token, {"confirm": True})
            self.assertEqual((status, reply["error"]["code"]), (401, "unauthorized"), token)
        self.assertTrue(os.path.exists(self.webui_path))

    def test_a_token_that_dies_while_the_reset_waits_for_the_gate_resets_nothing(self):
        token = self.first_run()["token"]
        acquire = self.app._acquire_gate

        def lock_first():
            self.app.lock()                     # another request locked the GUI in the meantime
            return acquire()
        with unittest.mock.patch.object(self.app, "_acquire_gate", side_effect=lock_first):
            self.assertEqual(self.app.gate_reset(token, {"confirm": True})[0], 401)
        self.assertTrue(os.path.exists(self.webui_path))
        self.assertTrue(self.app._gate_busy.acquire(blocking=False))          # and the gate was given back
        self.app._gate_busy.release()

    def test_a_foreign_origin_is_refused_even_with_the_token(self):
        self.first_run()
        for origin in (None, "http://evil.example"):
            self.assertEqual(self.post("/api/gate/reset", {"confirm": True}, origin=origin)[0], 403, origin)
        self.assertTrue(os.path.exists(self.webui_path))

    def test_the_session_resets_the_gui_which_can_then_be_set_up_again(self):
        old = self.first_run()["token"]
        luggage = self.make_luggage()
        self.ok("/api/luggage.open", {"path": luggage, "passphrase": PASS})
        status, reply, _ = self.post("/api/gate/reset", {})                           # needs an explicit confirm
        self.assertEqual((status, reply["error"]["code"]), (400, "bad_params"))
        self.assertTrue(os.path.exists(self.webui_path))
        self.assertEqual(self.ok("/api/gate/reset", {"confirm": True}), {"deleted": True})
        self.assertFalse(os.path.exists(self.webui_path))
        self.assertTrue(os.path.exists(luggage))
        self.assertEqual(self.get("/api/browser.list", token=old)[0], 401)             # the session ended with it
        state = self.get("/api/gate/state")[1]["result"]
        self.assertEqual((state["state"], state["session_active"]), ("no_gui", False))
        self.first_run("another passphrase for the gui 2")
        self.assertEqual(self.ok("/api/browser.list", verb="GET")["recents"], [])
        self.ok("/api/luggage.open", {"path": luggage, "passphrase": PASS})            # the old session let go of it

    def test_a_file_that_cannot_be_deleted_is_reported(self):
        self.first_run()
        with unittest.mock.patch.object(web.os, "remove", side_effect=PermissionError(13, "Permission denied")):
            status, reply, _ = self.post("/api/gate/reset", {"confirm": True})
        self.assertEqual((status, reply["error"]["code"]), (500, "io_error"))
        self.assertTrue(os.path.exists(self.webui_path))


class TestRemovalByHand(Base):
    """The web UI luggage is removed and set up anew from a terminal (`cl gui reset`, or by hand). This same server
    then serves the new one, with nothing left over from before."""

    def remove(self):
        os.remove(self.webui_path)

    def replace(self, passphrase=WEBUI_PASS):
        """`rm ... && cl gui setup`, between two requests: the server never sees the file missing."""
        self.remove()
        self.make_gui(passphrase)

    def state(self):
        return self.get("/api/gate/state", token=None)[1]["result"]

    PUBLIC_KEYS = {"state", "version", "session_active", "retry_after", "locked_out"}

    def test_the_gate_state_gives_no_paths_and_no_client_can_change_the_program_it_names(self):
        program = "~/some venv/bin/cl"
        self.app.program = program
        state = self.state()
        self.assertEqual(state["state"], "no_gui")
        self.assertEqual(set(state), self.PUBLIC_KEYS | {"program"})
        self.first_run()
        self.ok("/api/session.lock", {})
        self.assertEqual(set(self.state()), self.PUBLIC_KEYS | {"program", "webui"})
        for path in ("/api/gate/state?path=/etc/passwd&program=x", "/api/gate/state?webui_path=/tmp/x"):
            reply = self.get(path, token=None, headers={"X-Forwarded-Prefix": "/etc"})[1]
            self.assertEqual(reply["result"]["program"], program, path)
        self.post("/api/gate/unlock", {"passphrase": "wrong", "path": "/etc/passwd", "program": "x"}, token=None)
        self.assertEqual(self.state()["program"], program)
        self.app.program = None                                           # plain `cl` is found: nothing to say
        self.assertEqual(set(self.state()), self.PUBLIC_KEYS | {"webui"})

    def lock_out(self):
        for _ in range(web.Throttle.LOCKOUT_AFTER):
            self.clock.t += web.Throttle.DELAY_MAX + 1
            self.assertEqual(self.unlock("wrong")[0], 401)
        self.assertTrue(self.state()["locked_out"])

    def test_a_lockout_does_not_carry_over_to_the_new_setup(self):
        self.first_run()
        self.ok("/api/session.lock", {})
        for seen_missing in (True, False):
            with self.subTest(seen_missing=seen_missing):
                self.lock_out()
                passphrase = f"the next passphrase for the gui {seen_missing}"
                if seen_missing:
                    self.remove()
                    state = self.state()
                    self.assertEqual((state["state"], state["retry_after"], state["locked_out"]), ("no_gui", 0, False))
                    self.make_gui(passphrase)
                else:
                    self.replace(passphrase)
                self.assertEqual(self.unlock(passphrase)[0], 200)                 # at once
                self.ok("/api/session.lock", {})
                self.token = None

    def test_a_password_gui_after_a_no_passphrase_one_is_not_taken_for_empty(self):
        self.make_gui("")
        self.assertTrue(self.post("/api/gate/try_empty", {}, token=None)[1]["result"]["opened"])
        self.token = None
        self.app.lock()
        self.assertTrue(self.state()["webui"]["empty_passphrase"])
        self.replace()
        self.assertFalse(self.state()["webui"]["empty_passphrase"])
        self.assertEqual(self.post("/api/gate/auto", {}, token=None)[1]["result"]["opened"], False)
        self.assertEqual(self.unlock()[0], 200)

    def test_a_no_passphrase_gui_after_a_password_one_opens_by_itself(self):
        self.first_run()
        self.ok("/api/session.lock", {})
        self.assertFalse(self.post("/api/gate/try_empty", {}, token=None)[1]["result"]["opened"])   # remembered
        self.replace("")
        reply = self.post("/api/gate/try_empty", {}, token=None)[1]
        self.assertTrue(reply["result"]["opened"], reply)

    def test_a_session_does_not_outlive_its_gui_luggage(self):
        """Another tab may hold a session (with the idle timer paused it never expires): it must not block the new GUI."""
        for first_look in ("gate state", "unlock", "session request", "reaper"):
            for replaced in (False, True):
                with self.subTest(first_look=first_look, replaced=replaced):
                    token = self.first_run()["token"]
                    luggage = self.make_luggage(f"{first_look}{replaced}.lug")
                    self.ok("/api/luggage.open", {"path": luggage, "passphrase": PASS})
                    self.replace("new gui passphrase 1 two") if replaced else self.remove()
                    if first_look == "gate state":
                        state = self.state()
                        self.assertEqual((state["state"], state["session_active"]),
                                         ("locked" if replaced else "no_gui", False))
                    elif first_look == "unlock":
                        status, reply, _ = self.post("/api/gate/unlock", {"passphrase": "new gui passphrase 1 two"},
                                                     token=None)
                        self.assertEqual(status, 200 if replaced else 409, reply)
                        self.app.lock() if replaced else None
                    elif first_look == "session request":
                        self.assertEqual(self.get("/api/browser.list")[0], 401)
                    else:
                        self.app.expire_if_idle()
                        self.assertFalse(self.app.session_active)
                    self.token = None
                    self.assertEqual(self.get("/api/browser.list", token=token)[0], 401)
                    if not replaced:
                        self.make_gui("new gui passphrase 1 two")
                    self.assertEqual(self.unlock("new gui passphrase 1 two")[0], 200)
                    self.assertEqual(self.ok("/api/browser.list", verb="GET")["recents"], [])
                    self.ok("/api/luggage.open", {"path": luggage, "passphrase": PASS})    # the old session let go of it
                    self.ok("/api/gate/reset", {"confirm": True})
                    self.token = None

    def test_the_gui_luggage_being_written_to_ends_nothing(self):
        self.first_run()
        for number in range(3):
            self.ok("/api/settings.set", {"key": "maximized", "value": bool(number % 2)})
            self.assertTrue(self.state()["session_active"])
        self.ok("/api/browser.list", verb="GET")

    def test_a_replacement_during_an_unlock_gives_no_session(self):
        self.first_run()
        self.ok("/api/session.lock", {})
        self.token = None
        real = web.Backend.call

        def replaced_meanwhile(backend, method, params=None):
            reply = real(backend, method, params)
            if method == "luggage.open":
                self.replace("another one entirely 12")
            return reply
        with unittest.mock.patch.object(web.Backend, "call", replaced_meanwhile):
            status, reply = self.unlock()
        self.assertEqual((status, reply["error"]["code"]), (409, "gui_changed"), reply)
        self.assertFalse(self.app.session_active)
        self.assertEqual(self.unlock("another one entirely 12")[0], 200)

    def test_a_damaged_gui_luggage_is_still_shown_as_locked(self):
        os.makedirs(os.path.dirname(self.webui_path))
        for content in (b"", b"not a database at all" * 100):
            with self.subTest(content=content[:10]):
                with open(self.webui_path, "wb") as handle:
                    handle.write(content)
                state = self.state()
                self.assertEqual(state["state"], "locked")
                self.assertEqual(self.post("/api/gate/auto", {}, token=None)[0], 200)
                self.assertNotEqual(self.unlock()[0], 200)
                self.assertEqual(self.state()["state"], "locked")
        self.remove()
        self.assertEqual(self.state()["state"], "no_gui")
        self.first_run()

    def test_a_file_that_cannot_be_looked_at_is_reported(self):
        self.first_run()
        self.ok("/api/session.lock", {})
        with unittest.mock.patch.object(self.app._helper, "public_info", side_effect=OSError("cannot read")):
            state = self.state()
        self.assertEqual(state["state"], "locked")
        self.assertIn("error", state["webui"])


class TestNoIdleExit(unittest.TestCase):
    """--no-idle-exit (the user service): the server stays, the sessions still expire."""

    def test_the_server_never_stops_by_itself_but_the_session_still_expires(self):
        with tempfile.TemporaryDirectory() as directory:
            clock = FakeClock()
            app = web.App(port=0, webui_path=os.path.join(directory, "cryptoluggage", "webui.lug"), root=directory,
                          clock=clock, server_idle=None, log=io.StringIO())
            os.makedirs(os.path.dirname(app.webui_path))
            with open(app.webui_path, "wb"):
                pass
            app.sync_webui()
            app._start_session()
            clock.t += web.SESSION_IDLE_SECONDS + 1
            self.assertTrue(app.expire_if_idle())
            self.assertFalse(app.session_active)
            clock.t += 100 * web.SERVER_IDLE_SECONDS
            self.assertFalse(app.should_stop())

    def test_the_option_reaches_the_server(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "m.lug")
            _fast_create_new(path, bytearray(b"x")).close()
            for argv, expected in (([], web.SERVER_IDLE_SECONDS), (["--no-idle-exit"], None)):
                seen = []
                with unittest.mock.patch("sys.stdout", io.StringIO()), \
                        unittest.mock.patch.object(web.WebServer, "serve_forever",
                                                   lambda server: seen.append(server.app.server_idle)):
                    code = web.main(argv + ["--no-browser", "--no-tray"], port=free_port(), webui_path=path)
                self.assertEqual((code, seen), (0, [expected]))


class TestTrayLink(unittest.TestCase):
    """`cl gui` feeds its tray helper one word per line: open / closed, as the session starts and ends."""

    def test_the_helper_is_told_when_the_gui_opens_and_closes(self):
        import sys
        import tempfile
        import time
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "log")
            fake = ("import sys\nwith open(sys.argv[1], 'w') as out:\n    for line in sys.stdin:\n"
                    "        out.write(line); out.flush()\n")
            app = web.App(port=0, webui_path=os.path.join(d, "webui.lug"), root=d, log=open(os.devnull, "w"))
            link = web.TrayLink(app, "http://localhost:1/", command=[sys.executable, "-c", fake, log])
            link.POLL_SECONDS = 0.05
            with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TRAY": ""}):
                self.assertTrue(link.start())
            try:
                def lines():
                    if not os.path.exists(log):
                        return []
                    with open(log) as handle:
                        return handle.read().split()
                deadline = time.time() + 5
                while lines() != ["closed"] and time.time() < deadline:
                    time.sleep(0.05)
                self.assertEqual(lines(), ["closed"])
                app.token = "x"                                  # a session: the GUI is open
                while lines() != ["closed", "open"] and time.time() < deadline:
                    time.sleep(0.05)
                self.assertEqual(lines(), ["closed", "open"])
                app.token = None
                while lines() != ["closed", "open", "closed"] and time.time() < deadline:
                    time.sleep(0.05)
                self.assertEqual(lines(), ["closed", "open", "closed"])
            finally:
                app.stop_requested.set()
                link.stop()

    def test_a_helper_that_stops_is_started_again_with_the_current_state_and_not_for_ever(self):
        import time
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "log")
            # notes that it started, then stops at once
            fake = "import sys\nwith open(sys.argv[1], 'a') as out:\n    out.write('started\\n')\n"
            app = web.App(port=0, webui_path=os.path.join(d, "webui.lug"), root=d, log=open(os.devnull, "w"))
            link = web.TrayLink(app, "http://localhost:1/", command=[sys.executable, "-c", fake, log])
            link.POLL_SECONDS = 0.02
            link.RESTART_DELAYS = (0.02, 0.02, 0.02)
            with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TRAY": ""}), \
                    unittest.mock.patch("sys.stderr", io.StringIO()) as err:
                self.assertTrue(link.start())
                try:
                    link._thread.join(20)
                    self.assertFalse(link._thread.is_alive())
                finally:
                    app.stop_requested.set()
                    link.stop()
            with open(log) as handle:
                self.assertEqual(handle.read().split(), ["started"] * 4)           # once, and three more times
            self.assertIn("keeps stopping", err.getvalue())
            self.assertFalse(link._launch())                                       # nothing is started after stop()

    def test_the_real_command_passes_the_current_state_each_time(self):
        app = web.App(port=0, webui_path="/nonexistent/webui.lug", root="/tmp", log=open(os.devnull, "w"))
        link = web.TrayLink(app, "http://localhost:1/")
        commands = []
        with unittest.mock.patch.object(web.subprocess, "Popen", side_effect=lambda command, **kw: commands.append(command) or unittest.mock.DEFAULT), \
                unittest.mock.patch.object(web.threading, "Thread"), \
                unittest.mock.patch.object(web.os.path, "exists", return_value=True), \
                unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TRAY": ""}):
            self.assertTrue(link.start())
            app.token = "x"
            link._launch()
        self.assertEqual([command[-2:] for command in commands], [["--state", "closed"], ["--state", "open"]])
        self.assertEqual(commands[0][:-2], commands[1][:-2])

    def test_it_can_be_turned_off_and_a_missing_helper_is_not_fatal(self):
        app = web.App(port=0, webui_path="/nonexistent/webui.lug", root="/tmp", log=open(os.devnull, "w"))
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TRAY": "1"}):
            self.assertFalse(web.TrayLink(app, "http://localhost:1/").start())
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TRAY": ""}):
            link = web.TrayLink(app, "http://localhost:1/", command=["/nonexistent/helper"])
            self.assertFalse(link.start())


if __name__ == "__main__":
    unittest.main()

