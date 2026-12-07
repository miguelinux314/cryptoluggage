#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The passkey keyslot through the method layer (cryptoluggage/serve.py) and the local web server (cryptoluggage/web.py).

The browser is modelled by test/fake_webauthn.py at the level of the payloads the page sends; no real browser, no hardware.
"""
try:
    import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
except ImportError:      # the helper is not in every checkout
    pass
import base64
import io
import json
import os
import re
import sys
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import test_serve as ts
import test_web as tw
from cryptoluggage import Luggage, serve, web
from fake_webauthn import FakeBrowserPasskeys, b64

PASS = "correct horse battery staple 1"


class TestServeMethods(ts.Base):
    def passkey_luggage(self, authenticator=None):
        """A password luggage with a passkey slot added through keys.add; returns (client, authenticator)."""
        authenticator = authenticator or FakeBrowserPasskeys()
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        err = c.err("keys.add", kind="passkey", passkey=authenticator.enrol_payload())
        self.assertEqual(err["code"], "confirmation_required")
        self.assertEqual(err["word"], "TRUST")
        return c, authenticator

    def add(self, c, authenticator, **override):
        payload = authenticator.enrol_payload()
        payload.update(override)
        return c.call("keys.add", kind="passkey", passkey=payload, confirm="TRUST")

    def test_enrol_list_info_open_remove_round_trip(self):
        c, authenticator = self.passkey_luggage()
        reply = self.add(c, authenticator)
        self.assertTrue(reply["ok"], reply)
        slot_id = reply["result"]["slot_id"]
        listing = c.ok("keys.list")
        rows = {row["slot_id"]: row for row in listing["slots"]}
        self.assertEqual(rows[slot_id]["type"], "passkey")
        self.assertIn("browser", rows[slot_id]["details"])
        self.assertEqual(listing["info"]["keyslot_counts_public"], {"passphrase": 1, "passkey": 1})
        self.assertIn("passkey", listing["summary"])
        c.ok("luggage.close")
        info = c.ok("luggage.info", path=self.path)
        self.assertTrue(info["has_passkey"])
        self.assertEqual(info["passkey_rp_id"], "localhost")
        self.assertEqual(len(info["passkeys"]), 1)
        self.assertFalse(info["pin_likely"])
        summary = c.ok("luggage.open", path=self.path, passkey=authenticator.unlock_payload(info["passkeys"]))
        self.assertEqual(summary["unlocked_with"], "passkey")
        opened = [row for row in c.ok("keys.list")["slots"] if row["opened_this_session"]]
        self.assertEqual([row["type"] for row in opened], ["passkey"])
        passphrase_slot = [r for r in c.ok("keys.list")["slots"] if r["type"] == "passphrase"][0]["slot_id"]
        self.assertEqual(c.ok("keys.remove", slot_id=passphrase_slot, confirm="NOPASS"), {"revoked": True})

    def test_remove_the_passkey_and_the_last_slot_rule(self):
        c, authenticator = self.passkey_luggage()
        slot_id = self.add(c, authenticator)["result"]["slot_id"]
        self.assertEqual(c.ok("keys.remove", slot_id=slot_id), {"revoked": True})
        only = c.ok("keys.list")["slots"]
        self.assertEqual(len(only), 1)
        self.assertEqual(c.err("keys.remove", slot_id=only[0]["slot_id"])["code"], "keyslot_error")

    def test_removing_the_passphrase_leaves_a_passkey_only_luggage_with_a_typed_confirmation(self):
        c, authenticator = self.passkey_luggage()
        self.add(c, authenticator)
        passphrase_slot = [r for r in c.ok("keys.list")["slots"] if r["type"] == "passphrase"][0]
        err = c.err("keys.remove", slot_id=passphrase_slot["slot_id"])
        self.assertEqual(err["code"], "confirmation_required")
        self.assertEqual(err["word"], "NOPASS")
        self.assertIn("passkey", err["warning"])
        c.ok("keys.remove", slot_id=passphrase_slot["slot_id"], confirm="NOPASS")
        c.ok("luggage.close")
        error = c.err("luggage.open", path=self.path)
        self.assertEqual(error["code"], "passkey_required")
        self.assertEqual(len(error["passkeys"]), 1)
        c.ok("luggage.open", path=self.path, passkey=authenticator.unlock_payload(error["passkeys"]))

    def test_unlock_failures_are_uniform_and_malformed_payloads_are_bad_params(self):
        c, authenticator = self.passkey_luggage()
        self.add(c, authenticator)
        c.ok("luggage.close")
        public = c.ok("luggage.info", path=self.path)["passkeys"]
        good = authenticator.unlock_payload(public)
        wrong_secret = dict(good, prf=b64(os.urandom(32)))
        unknown_credential = {"credential_id": b64(os.urandom(32)), "prf": b64(os.urandom(32))}
        self.assertEqual(c.err("luggage.open", path=self.path, passkey=wrong_secret)["code"], "unlock_failed")
        self.assertEqual(c.err("luggage.open", path=self.path, passkey=unknown_credential)["code"], "unlock_failed")
        self.assertEqual(c.err("luggage.open", path=self.path, passkey=wrong_secret)["message"],
                         c.err("luggage.open", path=self.path, passkey=unknown_credential)["message"])
        for bad in ({}, {"credential_id": good["credential_id"]}, dict(good, prf=b64(os.urandom(31))),
                    dict(good, prf=b64(os.urandom(33))), dict(good, prf="!!!"), dict(good, prf=5),
                    dict(good, credential_id=b64(os.urandom(3))), dict(good, credential_id=None), "x", 5, [good]):
            self.assertEqual(c.err("luggage.open", path=self.path, passkey=bad)["code"], "bad_params", bad)
        self.assertEqual(c.err("luggage.open", path=self.path, passkey=good, passphrase=PASS)["code"], "bad_params")
        c.ok("luggage.open", path=self.path, passkey=good)               # still fine after all that

    def test_enrol_refusals_enrol_nothing(self):
        c, authenticator = self.passkey_luggage()
        before = c.ok("keys.list")["slots"]
        problems = [
            ("passkey_unstable", {"prf_check": b64(os.urandom(32))}),
            ("passkey_unstable", {"uv_check": True}),
            ("passkey_unstable", {"prf": b64(b"\0" * 32), "prf_check": b64(b"\0" * 32)}),
            ("bad_params", {"prf": b64(os.urandom(16)), "prf_check": b64(os.urandom(16))}),
            ("bad_params", {"salt": b64(os.urandom(16))}),
            ("bad_params", {"credential_id": "###"}),
            ("bad_params", {"uv": "yes"}),
            ("bad_params", {"prf_check": None}),
        ]
        for code, override in problems:
            self.assertEqual(self.add(c, authenticator, **override)["error"]["code"], code, override)
        self.assertEqual(c.err("keys.add", kind="passkey", confirm="TRUST")["code"], "bad_params")
        self.assertEqual(c.err("keys.add", kind="passkey", passkey=authenticator.enrol_payload(), confirm="no")["code"],
                         "confirmation_required")
        self.assertEqual(c.ok("keys.list")["slots"], before)

    def test_the_same_credential_is_not_enrolled_twice(self):
        c, authenticator = self.passkey_luggage()
        first = authenticator.enrol_payload()
        self.assertTrue(c.call("keys.add", kind="passkey", passkey=first, confirm="TRUST")["ok"])
        again = dict(first, salt=b64(os.urandom(32)))        # same credential, another salt
        reply = c.call("keys.add", kind="passkey", passkey=again, confirm="TRUST")
        self.assertEqual(reply["error"]["code"], "keyslot_error")

    def test_create_a_passkey_only_luggage(self):
        # A passkey that verified the user (PIN / fingerprint, uv true) needs no typed word.
        authenticator = FakeBrowserPasskeys(uv=True)
        c = self.start()
        payload = authenticator.enrol_payload()
        summary = c.ok("luggage.create", path=self.path, kind="passkey", passkey=payload)
        self.assertEqual(summary["unlocked_with"], "passkey")
        slots = c.ok("keys.list")["slots"]
        self.assertEqual([s["type"] for s in slots], ["passkey"])
        self.assertIn("touch + PIN/biometric", slots[0]["details"])
        c.ok("luggage.close")
        info = c.ok("luggage.info", path=self.path)
        self.assertFalse(info["has_passphrase"])
        self.assertTrue(info["pin_likely"] is False)
        c.ok("luggage.open", path=self.path, passkey=authenticator.unlock_payload(info["passkeys"]))

    def test_a_touch_only_passkey_still_needs_the_typed_word_to_create_a_luggage(self):
        authenticator = FakeBrowserPasskeys(uv=False)
        c = self.start()
        payload = authenticator.enrol_payload()
        err = c.err("luggage.create", path=self.path, kind="passkey", passkey=payload)
        self.assertEqual((err["code"], err["word"]), ("confirmation_required", "PASSKEY"))
        self.assertIn("NO passphrase", err["warning"])
        self.assertIn("did not ask for a PIN or fingerprint", err["warning"])
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(c.ok("luggage.create_warning", kind="passkey")["word"], "PASSKEY")
        summary = c.ok("luggage.create", path=self.path, kind="passkey", passkey=payload, confirm="PASSKEY")
        self.assertEqual(summary["unlocked_with"], "passkey")

    def test_add_keyslot_asks_for_the_word_only_when_the_passkey_did_not_verify_the_user(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        verified = FakeBrowserPasskeys(uv=True)
        reply = c.call("keys.add", kind="passkey", passkey=verified.enrol_payload())
        self.assertTrue(reply["ok"], reply)
        touch_only = FakeBrowserPasskeys(uv=False)
        err = c.err("keys.add", kind="passkey", passkey=touch_only.enrol_payload())
        self.assertEqual((err["code"], err["word"]), ("confirmation_required", "TRUST"))
        self.assertIn("did not ask for a PIN or fingerprint", err["warning"])
        self.assertEqual(len(c.ok("keys.list")["slots"]), 2)          # nothing was added by the refused call
        self.assertTrue(c.call("keys.add", kind="passkey", passkey=touch_only.enrol_payload(), confirm="TRUST")["ok"])
        self.assertEqual(len(c.ok("keys.list")["slots"]), 3)

    def test_create_with_an_unstable_passkey_leaves_no_file(self):
        authenticator = FakeBrowserPasskeys()
        c = self.start()
        payload = dict(authenticator.enrol_payload(), prf_check=b64(os.urandom(32)))
        self.assertEqual(c.err("luggage.create", path=self.path, kind="passkey", passkey=payload,
                               confirm="PASSKEY")["code"], "passkey_unstable")
        self.assertFalse(os.path.exists(self.path))


class TestGateWithPasskey(tw.Base):
    def passkey_first_run(self, authenticator):
        """A GUI luggage that opens with a passkey only, and an unlocked session. The terminal set-up cannot make one
        (it takes a browser); such luggages exist from the former set-up in the page, and still unlock."""
        os.makedirs(os.path.dirname(self.webui_path), mode=0o700, exist_ok=True)
        server = serve.Server(None, None, log=io.StringIO())
        server.luggage_create(self.webui_path, "passkey", passkey=authenticator.enrol_payload(), confirm="PASSKEY")
        server._close_luggage()
        passkeys = self.get("/api/gate/state", token=None)[1]["result"]["webui"]["passkeys"]
        return self.post("/api/gate/unlock", {"passkey": authenticator.unlock_payload(passkeys)}, token=None)

    def test_a_passkey_gui_luggage_unlocks_with_it_and_nothing_else(self):
        authenticator = FakeBrowserPasskeys()
        status, reply, _ = self.passkey_first_run(authenticator)
        self.assertEqual(status, 200, reply)
        self.token = reply["result"]["token"]
        self.ok("/api/session.lock")
        self.token = None
        state = self.get("/api/gate/state")[1]["result"]
        self.assertEqual(state["state"], "locked")
        manager = state["webui"]
        self.assertTrue(manager["has_passkey"])
        self.assertFalse(manager["has_passphrase"])
        self.assertEqual(manager["passkey_rp_id"], "localhost")
        self.assertEqual(len(manager["passkeys"]), 1)
        # nothing without the passkey: no passphrase, no payload
        status, reply, _ = self.post("/api/gate/unlock", {}, token=None)
        self.assertEqual((status, reply["error"]["code"]), (400, "bad_params"))
        self.assertNotIn("token", json.dumps(reply))
        payload = authenticator.unlock_payload(manager["passkeys"])
        status, reply, _ = self.post("/api/gate/unlock", {"passkey": payload}, token=None)
        self.assertEqual(status, 200, reply)
        self.token = reply["result"]["token"]
        self.assertEqual(self.ok("/api/session.state", verb="GET")["root"], self.root)

    def test_wrong_passkey_goes_through_the_throttle_and_the_right_one_waits(self):
        authenticator = FakeBrowserPasskeys()
        status, reply, _ = self.passkey_first_run(authenticator)
        self.token = reply["result"]["token"]
        self.ok("/api/session.lock")
        self.token = None
        manager = self.get("/api/gate/state")[1]["result"]["webui"]
        good = authenticator.unlock_payload(manager["passkeys"])
        wrong = dict(good, prf=b64(os.urandom(32)))
        status, reply, _ = self.post("/api/gate/unlock", {"passkey": wrong}, token=None)
        self.assertEqual((status, reply["error"]["code"], reply["error"]["retry_after"]), (401, "unlock_failed", 1))
        self.assertEqual(reply["error"]["message"], "Wrong passphrase or key.")
        status, reply, _ = self.post("/api/gate/unlock", {"passkey": good}, token=None)      # too soon: not even tried
        self.assertEqual((status, reply["error"]["code"]), (429, "throttled"))
        other = FakeBrowserPasskeys()
        other_payload = dict(good, credential_id=b64(other.create()[0]))
        self.clock.t += 1
        status, reply, _ = self.post("/api/gate/unlock", {"passkey": other_payload}, token=None)
        self.assertEqual((status, reply["error"]["code"], reply["error"]["message"]),
                         (401, "unlock_failed", "Wrong passphrase or key."))
        self.assertEqual(reply["error"]["retry_after"], 2)
        self.clock.t += 2
        self.assertEqual(self.post("/api/gate/unlock", {"passkey": good}, token=None)[0], 200)

    def test_lockout_applies_to_passkey_attempts_too(self):
        authenticator = FakeBrowserPasskeys()
        self.token = self.passkey_first_run(authenticator)[1]["result"]["token"]
        self.ok("/api/session.lock")
        self.token = None
        manager = self.get("/api/gate/state")[1]["result"]["webui"]
        good = authenticator.unlock_payload(manager["passkeys"])
        for _ in range(10):
            self.clock.t += 40
            status, reply, _ = self.post("/api/gate/unlock", {"passkey": dict(good, prf=b64(os.urandom(32)))}, token=None)
            self.assertEqual(status, 401)
        status, reply, _ = self.post("/api/gate/unlock", {"passkey": good}, token=None)
        self.assertEqual((status, reply["error"]["code"]), (429, "locked_out"))

    def test_malformed_payloads_are_400_and_do_not_feed_the_throttle(self):
        authenticator = FakeBrowserPasskeys()
        self.token = self.passkey_first_run(authenticator)[1]["result"]["token"]
        self.ok("/api/session.lock")
        self.token = None
        good = authenticator.unlock_payload(self.get("/api/gate/state")[1]["result"]["webui"]["passkeys"])
        for bad in ({"passkey": "x"}, {"passkey": {}}, {"passkey": dict(good, prf=b64(os.urandom(31)))},
                    {"passkey": dict(good, prf=12)}, {"passkey": good, "passphrase": "x"}):
            status, reply, _ = self.post("/api/gate/unlock", bad, token=None)
            self.assertEqual((status, reply["error"]["code"]), (400, "bad_params"), bad)
        self.assertEqual(self.get("/api/gate/state")[1]["result"]["retry_after"], 0)
        self.assertEqual(self.post("/api/gate/unlock", {"passkey": good}, token=None)[0], 200)

    def post_framed(self, path, body, token=None, **tamper):
        return self.request("POST", path, raw_body=tw.frame(body, **tamper), headers=tw.FRAMED, token=token)

    def test_framed_requests_carry_the_secrets_as_raw_bytes_that_are_zeroed_afterwards(self):
        """The page sends the PRF output as raw bytes after the JSON part: the request parameters never hold it as text,
        the bytearray the server read is zeroed when the request is done, and the flows work as with JSON."""
        authenticator = FakeBrowserPasskeys()
        status, reply, _ = self.passkey_first_run(authenticator)
        self.assertEqual(status, 200, reply)
        self.token = reply["result"]["token"]
        made = {"path": os.path.join(self.root, "framed.lug"), "kind": "passkey",
                "passkey": authenticator.enrol_payload()}
        status, reply, _ = self.post_framed("/api/luggage.create", made, token=self.token)
        self.assertEqual((status, reply["error"]["code"]), (400, "confirmation_required"))
        seen = []
        real_enrol = serve.Server._passkey_enrol_factor
        real_unlock = serve.Server._passkey_unlock_factor

        def spy(real):
            def wrapper(passkey):
                seen.append((passkey.get("prf"), passkey.get("prf_check")))
                self.assertIsInstance(passkey.get("prf"), bytearray)          # raw bytes, not base64 text
                self.assertEqual(len(passkey["prf"]), 32)
                return real(passkey)
            return staticmethod(wrapper)
        with unittest.mock.patch.object(serve.Server, "_passkey_enrol_factor", spy(real_enrol)), \
                unittest.mock.patch.object(serve.Server, "_passkey_unlock_factor", spy(real_unlock)):
            made.update(confirm="PASSKEY", passkey=authenticator.enrol_payload())
            status, reply, _ = self.post_framed("/api/luggage.create", made, token=self.token)
            self.assertEqual(status, 200, reply)
            self.ok("/api/session.lock")
            self.token = None
            manager = self.get("/api/gate/state")[1]["result"]["webui"]
            status, reply, _ = self.post_framed("/api/gate/unlock", {"passkey": authenticator.unlock_payload(manager["passkeys"])})
            self.assertEqual(status, 200, reply)
        self.assertEqual(len(seen), 2)
        for prf, check in seen:
            self.assertEqual(bytes(prf), bytes(32))                              # zeroed once the request was done
            self.assertTrue(check is None or bytes(check) == bytes(32))

    def test_malformed_frames_are_400_and_do_not_feed_the_throttle(self):
        authenticator = FakeBrowserPasskeys()
        self.token = self.passkey_first_run(authenticator)[1]["result"]["token"]
        self.ok("/api/session.lock")
        self.token = None
        good = authenticator.unlock_payload(self.get("/api/gate/state")[1]["result"]["webui"]["passkeys"])
        body = {"passkey": good}
        for tamper in ({"size": 0}, {"size": 10 ** 6}, {"spec": {"passkey.prf": [0, 99]}}, {"spec": {"passkey.prf": [-1, 32]}},
                       {"spec": {"passkey.prf": [0.5, 32]}}, {"spec": {"passkey.credential_id": [0, 32]}},
                       {"spec": {"passkey.prf": "no"}}, {"spec": [1]}, {"raw": b"short", "spec": {"passkey.prf": [0, 32]}}):
            status, reply, _ = self.post_framed("/api/gate/unlock", body, **tamper)
            self.assertEqual(status, 400, tamper)
        # a secret of the wrong length is bad_params, a malformed payload, not a wrong key
        status, reply, _ = self.post_framed("/api/gate/unlock", body, spec={"passkey.prf": [0, 31]})
        self.assertEqual((status, reply["error"]["code"]), (400, "bad_params"))
        # a frame cut short (the body ends before the JSON part does)
        status, reply, _ = self.request("POST", "/api/gate/unlock", raw_body=b"\x00\x00", headers=tw.FRAMED, token=None)
        self.assertEqual(status, 400)
        self.assertEqual(self.get("/api/gate/state")[1]["result"]["retry_after"], 0)
        self.assertEqual(self.post_framed("/api/gate/unlock", body)[0], 200)

    def test_passkey_secret_is_never_logged_or_kept_in_the_request(self):
        authenticator = FakeBrowserPasskeys()
        status, reply, _ = self.passkey_first_run(authenticator)
        self.token = reply["result"]["token"]
        payload = authenticator.enrol_payload()
        self.ok("/api/luggage.create", {"path": os.path.join(self.root, "x.lug"), "kind": "passkey", "passkey": payload,
                                        "confirm": "PASSKEY"})
        log = self.app._log.getvalue()
        self.assertIn("luggage.create ok", log)
        for needle in (payload["prf"], payload["prf_check"], payload["credential_id"], payload["salt"], self.token):
            self.assertNotIn(needle, log)

    def test_unlocking_and_managing_an_ordinary_luggage_through_the_session(self):
        self.first_run()
        path = self.make_luggage()
        authenticator = FakeBrowserPasskeys()
        lug = {"luggage": self.open_id(path)}
        self.ok("/api/secrets.set", dict(lug, name="a", text="secret value"))
        self.assertEqual(self.post("/api/keys.add", dict(lug, kind="passkey", passkey=authenticator.enrol_payload()))[1]["error"]["code"],
                         "confirmation_required")
        slot = self.ok("/api/keys.add", dict(lug, kind="passkey", passkey=authenticator.enrol_payload(), confirm="TRUST"))
        listing = self.ok("/api/keys.list", lug)
        self.assertEqual(sorted(r["type"] for r in listing["slots"]), ["passkey", "passphrase"])
        self.ok("/api/luggage.close", lug)
        info = self.ok("/api/luggage.info", {"path": path})
        self.assertEqual(info["keyslot_counts_public"], {"passphrase": 1, "passkey": 1})
        lug = {"luggage": self.ok("/api/luggage.open", {"path": path, "passkey": authenticator.unlock_payload(info["passkeys"])})["luggage"]}
        self.assertEqual(self.ok("/api/secrets.get", dict(lug, name="a")), "secret value")
        self.ok("/api/keys.remove", dict(lug, slot_id=slot["slot_id"]))
        self.assertEqual(self.ok("/api/keys.list", lug)["info"]["keyslot_counts_public"], {"passphrase": 1})

    def test_localhost_host_is_accepted_exactly_and_lookalikes_are_not(self):
        host = f"localhost:{self.port}"
        status, _, _ = self.get("/api/gate/state", headers={"Host": host})
        self.assertEqual(status, 200)
        status, reply, _ = self.post("/api/gate/unlock", {}, token=None, headers={"Host": host}, origin=f"http://{host}")
        self.assertNotEqual(status, 403)
        for bad_host in (f"localhost.evil.com:{self.port}", "localhost", f"LOCALHOST:{self.port}x", f"xlocalhost:{self.port}"):
            self.assertEqual(self.get("/api/gate/state", headers={"Host": bad_host})[0], 403, bad_host)
        # a page on 127.0.0.1 cannot post as localhost and vice versa
        status, _, _ = self.post("/api/gate/unlock", {}, token=None, headers={"Host": host},
                                 origin=f"http://127.0.0.1:{self.port}")
        self.assertEqual(status, 403)

    def test_page_and_script_are_served_with_a_strict_csp(self):
        status, body, response = self.get("/passkey.js")
        self.assertEqual(status, 200)
        self.assertTrue(response.getheader("Content-Type").startswith("text/javascript"))
        self.assertNotIn("unsafe-inline", response.getheader("Content-Security-Policy"))
        html = self.get("/")[1].decode()
        self.assertIn('<script src="passkey.js"></script>', html)
        for tag in re.findall(r"<script[^>]*>", html):
            self.assertIn("src=", tag)
        self.assertIn("/passkey.js", web.STATIC_FILES)


class TestGuiUrl(unittest.TestCase):
    def test_cl_gui_opens_localhost_not_the_ip(self):
        import io
        import contextlib
        import tempfile
        import threading
        directory = tempfile.mkdtemp(prefix="cl-web-url-")
        tw._fast_create_new(os.path.join(directory, "m.lug"), bytearray(b"x")).close()
        port = tw.free_port()
        opened = []
        out = io.StringIO()
        with unittest.mock.patch("webbrowser.open", side_effect=opened.append), \
                unittest.mock.patch.object(web.WebServer, "serve_forever", side_effect=KeyboardInterrupt), \
                contextlib.redirect_stdout(out):
            code = web.main([], port=port, webui_path=os.path.join(directory, "m.lug"))
        self.assertEqual(code, 0)
        self.assertIn(f"http://localhost:{port}/", out.getvalue())
        for _ in range(50):
            if opened:
                break
            threading.Event().wait(0.05)
        self.assertEqual(opened, [f"http://localhost:{port}/"])


if __name__ == "__main__":
    unittest.main()
