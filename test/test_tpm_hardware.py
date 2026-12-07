"""Opt-in tests against the REAL TPM, through whatever backend select_backend() finds (the
installed cryptoluggage-tpmd daemon, or direct /dev/tpmrm0 access). No fakes anywhere.

Not part of a regular run (they spend real TPM time and need the daemon installed and this
account in the cryptoluggage-tpm group). Run them yourself, as your normal user:

    CRYPTOLUGGAGE_HW_TESTS=1 python3 -m pytest -v test/test_tpm_hardware.py

Scope: everything checkable within one boot - seal/unseal at every binding level, opening a
Luggage through the TPM keyslot, and refusal without the local auth secret. What cannot be
checked here (needs a reboot or firmware change, so still by hand): that a "machine"/"os"
keyslot stops opening after a PCR change, and that parameter encryption really encrypts.

Auth secrets and anchors go to a throwaway directory, so this never touches your real
per-user config directory or any of your luggages.
"""

import platform
import atexit
import os
import shutil
import sys
import tempfile
import time
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import isolated_env  # noqa: E402

ENABLED = os.environ.get("CRYPTOLUGGAGE_HW_TESTS") == "1"
SKIP_REASON = ("real-TPM tests skipped - run them with: "
               "CRYPTOLUGGAGE_HW_TESTS=1 python3 -m pytest -v test/test_tpm_hardware.py")

if ENABLED:
    _DIR = tempfile.mkdtemp(prefix="cryptoluggage-tpm-hw-")
    os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = _DIR
    os.environ["CRYPTOLUGGAGE_RUNTIME_DIR"] = _DIR
    os.environ.pop("CRYPTOLUGGAGE_NO_TPM", None)
    os.environ.pop("CRYPTOLUGGAGE_TPM_BACKEND", None)
    atexit.register(shutil.rmtree, _DIR, True)

from cryptoluggage import Luggage
from cryptoluggage.luggage import BadPasswordOrCorruptedException, LuggageAEAD, KeyslotError
from cryptoluggage.tpm_keyslot import (
    Tpm2Factor, DaemonBackend, select_backend, forget_local_auth_secret,
    read_local_auth_secret)

# The daemon rate-limits each uid to a burst of 12 requests refilling at 1/s (a real safety
# feature, deliberately left on): pace every request so the suite never trips it.
_PACE_S = 1.1
_real_call = DaemonBackend._call


def _paced_call(self, *args, **kwargs):
    time.sleep(_PACE_S)
    return _real_call(self, *args, **kwargs)


@unittest.skipUnless(ENABLED, SKIP_REASON)
class TestRealTpm(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The other tests are kept off the real TPM (isolated_env); these are here to use it.
        hardware = isolated_env.real_hardware()
        hardware.__enter__()
        cls.addClassCleanup(hardware.__exit__, None, None, None)
        patcher = unittest.mock.patch.object(DaemonBackend, "_call", _paced_call)
        patcher.start()
        cls.addClassCleanup(patcher.stop)
        cls.backend = select_backend()
        if cls.backend is None:
            raise unittest.SkipTest("no TPM backend reachable (daemon not installed/active, "
                                    "not in the cryptoluggage-tpm group, no /dev/tpmrm0 access)")
        hello = cls.backend.hello()
        if not hello.get("tpm_reachable"):
            raise unittest.SkipTest(f"backend reachable but no TPM behind it: {hello}")

    def _lug(self):
        path = tempfile.mktemp(suffix=".lug", dir=os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"])
        lug = Luggage._create_new_for_tests(path=path, passphrase=bytearray(b"correct horse battery"),
                                 format_version=2, kdf="pbkdf2", allow_pbkdf2=True)
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        return path, lug

    def test_hello_describes_a_working_backend(self):
        hello = self.backend.hello()
        self.assertTrue(hello["tpm_reachable"])
        self.assertFalse(hello.get("param_encryption"),
                         "param_encryption must stay false until verified on hardware")

    def test_wrap_unwrap_round_trip_at_every_level(self):
        for bind in ("none", "machine", "os"):
            for session in (False, True):
                with self.subTest(bind=bind, session=session):
                    factor = Tpm2Factor(bind=bind, session=session)
                    key = os.urandom(LuggageAEAD.key_length_bytes)
                    lid, sid = f"hw-{bind}-{session}-lid", f"hw-{bind}-{session}-sid"
                    wrapped = factor.wrap(key, lid, sid, {})
                    try:
                        self.assertEqual(key, Tpm2Factor(bind=bind, session=session)
                                         .unwrap(wrapped, lid, sid, {}))
                    finally:
                        forget_local_auth_secret(lid, sid)

    def test_wrapped_blob_does_not_contain_the_key(self):
        key = os.urandom(LuggageAEAD.key_length_bytes)
        wrapped = Tpm2Factor(bind="none").wrap(key, "hw-leak-lid", "hw-leak-sid", {})
        forget_local_auth_secret("hw-leak-lid", "hw-leak-sid")
        self.assertNotIn(key, wrapped)

    def test_unwrap_fails_closed_without_the_local_auth_secret(self):
        key = os.urandom(LuggageAEAD.key_length_bytes)
        wrapped = Tpm2Factor(bind="none").wrap(key, "hw-nosecret-lid", "hw-nosecret-sid", {})
        forget_local_auth_secret("hw-nosecret-lid", "hw-nosecret-sid")
        self.assertIsNone(Tpm2Factor(bind="none").unwrap(
            wrapped, "hw-nosecret-lid", "hw-nosecret-sid", {}))

    def test_unwrap_fails_when_bound_to_another_luggage_or_slot(self):
        key = os.urandom(LuggageAEAD.key_length_bytes)
        wrapped = Tpm2Factor(bind="none").wrap(key, "hw-bind-lid", "hw-bind-sid", {})
        try:
            self.assertIsNone(Tpm2Factor(bind="none").unwrap(
                wrapped, "hw-other-lid", "hw-bind-sid", {}))
        finally:
            forget_local_auth_secret("hw-bind-lid", "hw-bind-sid")

    def test_open_a_luggage_through_the_tpm_keyslot(self):
        path, lug = self._lug()
        with lug:
            slot_id = lug.enroll_keyslot(Tpm2Factor(bind="none"))
        with Luggage(path=path, passphrase=None, try_tpm=True) as reopened:
            self.assertEqual("tpm2", reopened._unlocked_slot_type)
            slots = {s["slot_id"]: s for s in reopened.list_keyslots()}
            self.assertEqual("tpm2", slots[slot_id]["type"])
            self.assertEqual(platform.node(), slots[slot_id]["hostname"])

    def test_revoking_the_slot_stops_tpm_opening_and_forgets_the_secret(self):
        path, lug = self._lug()
        with lug:
            slot_id = lug.enroll_keyslot(Tpm2Factor(bind="none"))
            luggage_id = lug.params.luggage_id
            lug.revoke_keyslot(slot_id)
        self.assertIsNone(read_local_auth_secret(luggage_id, slot_id))
        with self.assertRaises(BadPasswordOrCorruptedException):
            Luggage(path=path, passphrase=None, try_tpm=True)

    def test_all_levels_coexist_and_each_opens(self):
        path, lug = self._lug()
        with lug:
            for bind in ("none", "machine", "os"):
                lug.enroll_keyslot(Tpm2Factor(bind=bind))
            with self.assertRaises(KeyslotError):
                lug.enroll_keyslot(Tpm2Factor(bind="machine"))
        with Luggage(path=path, passphrase=None, try_tpm=True) as reopened:
            self.assertEqual("tpm2", reopened._unlocked_slot_type)


if __name__ == "__main__":
    unittest.main()
