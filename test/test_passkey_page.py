#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cryptoluggage/webui/passkey.js, run under Node against a software WebAuthn stand-in (test/js/passkey_harness.js) and
feeding the real method layer. This is NOT a browser: the stand-in models navigator.credentials.create/get with the prf
extension. Skipped when Node is not installed. Real-browser behaviour is unverified (see ROADMAP.md).
"""
try:
    import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
except ImportError:      # the helper is not in every checkout
    pass
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import test_serve as ts

HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "js", "passkey_harness.js")
PASS = "correct horse battery staple 1"


@unittest.skipUnless(shutil.which("node"), "Node is not installed")
class TestPasskeyPage(ts.Base):
    def setUp(self):
        super().setUp()
        self.state = os.path.join(self.dir, "authenticator.json")

    def page(self, mode, payload=None, **options):
        arg = json.dumps(dict(payload or {}, options=options))
        out = subprocess.run(["node", HARNESS, mode, self.state, arg], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_enrol_then_unlock_through_the_real_page_script(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        enrolled = self.page("enrol")
        self.assertTrue(enrolled["ok"], enrolled)
        self.assertEqual(enrolled["calls"], ["create", "get:preferred", "get:discouraged"])
        payload = enrolled["result"]
        self.assertEqual(set(payload), {"credential_id", "salt", "prf", "uv", "prf_check", "uv_check", "attachment"})
        self.assertEqual(c.call("keys.add", kind="passkey", passkey=payload, confirm="TRUST")["ok"], True)
        c.ok("luggage.close")
        public = c.ok("luggage.info", path=self.path)["passkeys"]
        unlocked = self.page("unlock", {"passkeys": public})
        self.assertTrue(unlocked["ok"], unlocked)
        self.assertEqual(unlocked["calls"], ["get:discouraged"])
        self.assertEqual(set(unlocked["result"]), {"credential_id", "prf"})
        self.assertEqual(c.ok("luggage.open", path=self.path, passkey=unlocked["result"])["unlocked_with"], "passkey")

    def test_the_page_reports_each_step_before_its_browser_prompt(self):
        enrolled = self.page("enrol")
        self.assertEqual(enrolled["steps"], ["1/3 create the passkey", "2/3 read the secret", "3/3 confirm"])
        enrolled = self.page("enrol", secretAtCreate=True)
        self.assertEqual(enrolled["steps"], ["1/3 create the passkey", "2/2 confirm"])

    def test_secret_given_at_creation_saves_a_touch(self):
        enrolled = self.page("enrol", secretAtCreate=True)
        self.assertTrue(enrolled["ok"], enrolled)
        self.assertEqual(enrolled["calls"], ["create", "get:discouraged"])
        self.assertEqual(enrolled["result"]["prf"], enrolled["result"]["prf_check"])

    def test_user_verification_is_recorded_and_asked_for_again(self):
        c = self.start()
        c.ok("luggage.create", path=self.path, kind="password", passphrase=PASS)
        enrolled = self.page("enrol", uv=True)
        self.assertTrue(enrolled["result"]["uv"])
        self.assertEqual(enrolled["calls"][-1], "get:required")
        c.ok("keys.add", kind="passkey", passkey=enrolled["result"], confirm="TRUST")
        c.ok("luggage.close")
        public = c.ok("luggage.info", path=self.path)["passkeys"]
        self.assertTrue(public[0]["uv"])
        ok = self.page("unlock", {"passkeys": public})
        self.assertEqual(ok["calls"], ["get:required"])
        # The same credential, but the authenticator now skips verification: refused with a clear sentence.
        changed = self.page("unlock", {"passkeys": public}, uv=False)
        self.assertFalse(changed["ok"])
        self.assertIn("verified you differently", changed["message"])

    def test_an_authenticator_without_prf_is_refused_before_anything_is_sent(self):
        enrolled = self.page("enrol", prf=False)
        self.assertFalse(enrolled["ok"])
        self.assertIn("PRF", enrolled["message"])
        self.assertIn("Nothing was added", enrolled["message"])

    def test_wrong_address_cancel_and_short_secrets_have_clear_messages(self):
        by_ip = self.page("enrol", hostname="127.0.0.1")
        self.assertFalse(by_ip["ok"])
        self.assertIn("http://localhost:10099/", by_ip["message"])
        self.assertEqual(by_ip["calls"], [])
        self.assertFalse(self.page("available", hostname="127.0.0.1")["result"]["ok"])
        self.assertTrue(self.page("available")["result"]["ok"])
        self.page("enrol")                                     # a credential to ask for
        public = [{"credential_id": next(iter(json.load(open(self.state))["creds"])).replace("-", "+").replace("_", "/") + "=",
                   "salt": "A" * 43 + "=", "uv": False}]
        cancelled = self.page("unlock", {"passkeys": public}, cancel=True)
        self.assertFalse(cancelled["ok"])
        self.assertIn("cancelled", cancelled["message"])
        short = self.page("unlock", {"passkeys": public}, shortPrf=True)
        self.assertFalse(short["ok"])
        self.assertIn("did not give a secret", short["message"])
        self.assertFalse(self.page("unlock", {"passkeys": []})["ok"])


if __name__ == "__main__":
    unittest.main()
