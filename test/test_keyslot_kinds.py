"""cryptoluggage.keyslot_kinds / `cl info --keyslots`: the public, passphrase-less view of the keyslots."""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import json
import os
import subprocess
import sys
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(__file__))
import cryptoluggage
from cryptoluggage import Luggage
from fake_fido2 import FakeCtap2Device
from test_fido2_keyslot import _enroll_fido2, _random_password, _tmp_lug_path

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestKeyslotKinds(unittest.TestCase):
    def setUp(self):
        self.path = _tmp_lug_path()

    def tearDown(self):
        if os.path.exists(self.path):
            os.remove(self.path)

    def _create(self):
        return Luggage._create_new_for_tests(
            path=self.path, passphrase=_random_password(), format_version=2, kdf="pbkdf2", allow_pbkdf2=True)

    def test_passphrase_only(self):
        with self._create():
            pass
        self.assertEqual(
            cryptoluggage.keyslot_kinds(self.path),
            {"keyslots": [{"kind": "passphrase", "needs_pin": False, "unlockable_here": True}],
             "counts": {"passphrase": 1}})

    def test_fido2_pin_hint_and_device_presence(self):
        nopin_device = FakeCtap2Device()
        with self._create() as luggage:
            _enroll_fido2(luggage, nopin_device)
        result = cryptoluggage.keyslot_kinds(self.path, check_here=False)
        fido2 = [s for s in result["keyslots"] if s["kind"] == "fido2"]
        self.assertEqual(len(fido2), 1)
        self.assertIs(fido2[0]["needs_pin"], False)
        self.assertIsNone(fido2[0]["unlockable_here"])
        self.assertEqual(result["counts"], {"passphrase": 1, "fido2": 1})
        with unittest.mock.patch("fido2.hid.CtapHidDevice.list_devices", return_value=[object()]):
            self.assertIs(cryptoluggage.keyslot_kinds(self.path)["keyslots"][1]["unlockable_here"], True)
        with unittest.mock.patch("fido2.hid.CtapHidDevice.list_devices", return_value=[]):
            self.assertIs(cryptoluggage.keyslot_kinds(self.path)["keyslots"][1]["unlockable_here"], False)

    def test_required_hint_means_needs_pin(self):
        with self._create():
            pass
        with unittest.mock.patch.object(Luggage, "_public_keyslots_raw_from", return_value=json.dumps(
                [{"params": {}, "wrapped_key": "AAAA", "uv": "required"},
                 {"params": {}, "wrapped_key": "AAAA"}]).encode()):
            slots = Luggage.public_keyslots(self.path)
        self.assertEqual([s["needs_pin"] for s in slots], [True, None])

    def test_tpm_slot_and_route(self):
        import base64
        container = base64.b64encode(json.dumps({"t": "tpm2-sealed"}).encode()).decode()
        with self._create():
            pass
        raw = json.dumps([{"params": {}, "wrapped_key": container}]).encode()
        with unittest.mock.patch.object(Luggage, "_public_keyslots_raw_from", return_value=raw):
            with unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend", return_value=None):
                self.assertIs(cryptoluggage.keyslot_kinds(self.path)["keyslots"][0]["unlockable_here"], False)
            with unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend", return_value=object()):
                result = cryptoluggage.keyslot_kinds(self.path)
        self.assertEqual(result["keyslots"][0], {"kind": "tpm2", "needs_pin": False, "unlockable_here": True})

    def test_unreadable_file_is_none(self):
        self.assertIsNone(cryptoluggage.keyslot_kinds(self.path + ".missing"))
        with open(self.path, "wb") as f:
            f.write(b"not a luggage")
        self.assertIsNone(cryptoluggage.keyslot_kinds(self.path))

    def test_cli_prints_only_json(self):
        with self._create():
            pass
        done = subprocess.run([sys.executable, "-m", "cryptoluggage", "info", "--keyslots", self.path],
                              cwd=_ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0)
        self.assertEqual(json.loads(done.stdout)["counts"], {"passphrase": 1})
        bad = subprocess.run([sys.executable, "-m", "cryptoluggage", "info", "--keyslots", self.path + ".x"],
                             cwd=_ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("error", json.loads(bad.stdout))
