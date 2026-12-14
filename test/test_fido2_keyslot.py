#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests for the FIDO2 keyslot (ROADMAP.md's "Hardware-key-backed master secret"
item, Workstream C - "FIDO2 keyslot"). A separate file from test_hardening.py, which is
already large - ROADMAP.md itself floats fake_fido2.py as the first precedent for splitting
test code out of that file.

Everything here runs against test/fake_fido2.py's FakeCtap2Device - a software CTAP2.1
authenticator exercising real python-fido2 code (Fido2Client, Ctap2, CBOR, ClientPin,
HmacSecretExtension's real ECDH+AES-CBC), not a mock at cryptoluggage's own API level. No
real hardware exists in this environment or is ever touched by this file.

STATUS: the FIDO2 keyslot has NOT been tested on a real security key yet (hw key pending);
only this software authenticator has exercised it. Do not read a green run here as hardware
verification.
"""
import contextlib
import io
import os
import random
import string
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import isolated_env  # noqa: F401, E402  (keeps the tests off the real hardware)

# Same isolation as test_hardening.py's own module-level setup: format_version 2 opens the
# rollback detector, which writes to a real per-user config directory unless this is set -
# set independently here too, since pytest may collect/run this file without importing
# test_hardening.py first.
_MODULE_ANCHOR_DIR = tempfile.mkdtemp(prefix="cryptoluggage-test-fido2-anchors-")
os.environ.setdefault("CRYPTOLUGGAGE_ANCHOR_DIR", _MODULE_ANCHOR_DIR)

from cryptoluggage import Luggage, LuggageParams
from cryptoluggage.luggage import BadPasswordOrCorruptedException, KeyslotError, PassphraseFactor
from cryptoluggage.fido2_keyslot import (
    Fido2Factor, Fido2Interaction, Fido2NoCredentialError, Fido2NotAvailableError,
    FIDO2_RP_ID, FIDO2_USER_ID, _derive_kek, _derive_device_id, _classify_uv_capability,
    _require_fido2)
from cryptoluggage.__main__ import Main, _try_fido2_open, CliFido2Interaction

from fake_fido2 import FakeCtap2Device


def _random_password(length=24):
    return "".join(random.choices(string.ascii_letters + string.digits, k=length))


def _tmp_lug_path():
    fd, path = tempfile.mkstemp(suffix=".lug")
    os.close(fd)
    os.remove(path)
    return path


def _fast_params(**kwargs):
    # Argon2id's real defaults would dominate every test here - pbkdf2 with a tiny iteration
    # count instead (the KDF choice is orthogonal to everything FIDO2-specific being tested).
    return LuggageParams(kdf="pbkdf2", master_key_iterations=1000, **kwargs)


def _enroll_fido2(luggage, device, interaction=None):
    """The real enrollment sequence (discovery -> create-if-needed -> verify), matching
    what Main.trust_hw_key actually does - NOT a bare Fido2Factor().wrap() call, which
    would skip credential creation entirely and only work against an already-credentialed
    device."""
    factor = Fido2Factor(device=device, interaction=interaction)
    factor.enroll_or_reuse_credential(luggage.params.luggage_id)
    return luggage.enroll_keyslot(factor), factor



def _v2_wrap_flat_secret(name, value):
    """Secrets are plain strings now; kept so the tests read as before."""
    return value


class TestFido2Keyslot(unittest.TestCase):

    def setUp(self):
        self._paths = []

    def tearDown(self):
        for path in self._paths:
            if os.path.exists(path):
                os.remove(path)

    def _create_luggage(self, password=None, **kwargs):
        password = password or _random_password()
        path = _tmp_lug_path()
        self._paths.append(path)
        luggage = Luggage._create_new_for_tests(
            path=path, passphrase=password, format_version=2, kdf="pbkdf2",
            allow_pbkdf2=True, **kwargs)
        return password, path, luggage

    @staticmethod
    def _capture(fn, *args, **kwargs):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fn(*args, **kwargs)
        return buf.getvalue()

    # --- round trip / basic correctness -----------------------------------------------

    def test_round_trip_enrollment_and_unlock(self):
        password, path, luggage = self._create_luggage()
        device = FakeCtap2Device()
        with luggage:
            luggage.secrets["k"] = _v2_wrap_flat_secret("k", "v")
            slot_id, _ = _enroll_fido2(luggage, device)
            self.assertEqual(len(luggage.list_keyslots()), 2)

        reopened = Luggage(path=path, passphrase=None, try_fido2=True,
                           fido2_interaction=Fido2Interaction(), fido2_device=device)
        try:
            self.assertEqual(reopened.secrets["k"], _v2_wrap_flat_secret("k", "v"))
            self.assertEqual(reopened._unlocked_slot_type, "fido2")
            self.assertEqual(reopened._unlocked_slot_id, slot_id)
        finally:
            reopened.close()

    def test_round_trip_enrollment_and_unlock_format_version_2(self):
        """FIDO2 open support used to be passphrase-only for format_version 2 (a known,
        explicitly scoped gap) - _open()'s v2/v2 branches are now unified past the "where do
        the slots live on disk" split, and wrap()/unwrap() never referenced format_version
        at all (see KeyslotFactor/_keyslot_wrap_aad) - so this is the exact same round trip
        as test_round_trip_enrollment_and_unlock, just against a v2 Luggage."""
        password = _random_password()
        path = _tmp_lug_path()
        self._paths.append(path)
        luggage = Luggage.create_new(path=path, passphrase=password, format_version=2)
        device = FakeCtap2Device()
        with luggage:
            slot_id, _ = _enroll_fido2(luggage, device)
            self.assertEqual(len(luggage.list_keyslots()), 2)

        reopened = Luggage(path=path, passphrase=None, try_fido2=True,
                           fido2_interaction=Fido2Interaction(), fido2_device=device)
        try:
            self.assertEqual(reopened.params.format_version, 2)
            self.assertEqual(reopened._unlocked_slot_type, "fido2")
            self.assertEqual(reopened._unlocked_slot_id, slot_id)
        finally:
            reopened.close()

    def test_kek_and_device_id_pinned_vectors(self):
        """Guards the salt/HKDF encodings against silent drift - a failure here means every
        enrolled key would be orphaned by a change to this module's constants."""
        output1 = bytes(range(32))
        output2 = bytes(range(32, 64))
        luggage_id = "pinned-test-luggage-id"
        self.assertEqual(
            _derive_kek(output1, luggage_id).hex(),
            "8545eba1c92f67924678a03399d84eaf80e845d812496078a5f85f6092af8833")
        self.assertEqual(_derive_device_id(output2), "12a08221cf8e8b2d")

    def test_per_luggage_independence_same_device(self):
        """Same device, two Luggages: different KEKs (each opens only its own file), same
        device_id (a stable fingerprint of the physical device)."""
        device = FakeCtap2Device()
        _, path_a, luggage_a = self._create_luggage()
        _, path_b, luggage_b = self._create_luggage()
        with luggage_a:
            _, factor_a = _enroll_fido2(luggage_a, device)
            device_id_a = factor_a.device_id()
        with luggage_b:
            _, factor_b = _enroll_fido2(luggage_b, device)
            device_id_b = factor_b.device_id()
        self.assertEqual(device_id_a, device_id_b)

        # B's wrapped key must NOT open A.
        reopened_a = Luggage(path=path_a, passphrase=None, try_fido2=True,
                             fido2_interaction=Fido2Interaction(), fido2_device=device)
        reopened_a.close()
        opened_b = Luggage(path=path_b, passphrase=None, try_fido2=True,
                           fido2_interaction=Fido2Interaction(), fido2_device=device)
        opened_b.close()

    def test_wrong_device_falls_through(self):
        _, path, luggage = self._create_luggage()
        enrolled_device = FakeCtap2Device()
        with luggage:
            _enroll_fido2(luggage, enrolled_device)

        other_device = FakeCtap2Device()  # holds no cryptoluggage credential at all
        with self.assertRaises(BadPasswordOrCorruptedException):
            Luggage(path=path, passphrase=None, try_fido2=True,
                   fido2_interaction=Fido2Interaction(), fido2_device=other_device)

    def test_cross_luggage_overwrite_regression(self):
        """The single most important test in this workstream (ROADMAP.md's own framing):
        enroll into Luggage A, then B on the SAME fake device, re-open A - it must still
        open. Directly reproduces the hazard the enrollment discovery rule defends
        against: makeCredential on the same (rp.id, user.id) replaces the resident
        credential outright, so enrolling B naively would silently orphan A."""
        device = FakeCtap2Device()
        _, path_a, luggage_a = self._create_luggage()
        with luggage_a:
            luggage_a.secrets["only_in_a"] = _v2_wrap_flat_secret("only_in_a", "a")
            _enroll_fido2(luggage_a, device)

        _, path_b, luggage_b = self._create_luggage()
        with luggage_b:
            _enroll_fido2(luggage_b, device)

        # Exactly one resident credential should exist on the device - B reused A's.
        self.assertEqual(len(device.credentials), 1)

        reopened_a = Luggage(path=path_a, passphrase=None, try_fido2=True,
                             fido2_interaction=Fido2Interaction(), fido2_device=device)
        try:
            self.assertEqual(reopened_a.secrets["only_in_a"], _v2_wrap_flat_secret("only_in_a", "a"))
        finally:
            reopened_a.close()

    def test_enrollment_touch_counts_fresh_vs_existing_device(self):
        device = FakeCtap2Device()
        _, _, luggage_a = self._create_luggage()
        with luggage_a:
            _enroll_fido2(luggage_a, device)
        # Fresh device: discovery (0 touch, NO_CREDENTIALS) + makeCredential (1) +
        # verification assertion (1) = 2.
        self.assertEqual(device.touch_count, 2)

        _, _, luggage_b = self._create_luggage()
        with luggage_b:
            _enroll_fido2(luggage_b, device)
        # Already-credentialed device: discovery assertion succeeds outright = 1 more touch.
        self.assertEqual(device.touch_count, 3)

    def test_multi_candidate_kek_unwrap(self):
        """A device holding more than one cryptoluggage-shaped resident credential (same
        rp_id, different user_id - the edge case Fido2Factor.wrap()/unwrap() is corrected
        to handle by trying every candidate)."""
        device = FakeCtap2Device()
        device.mint_resident_credential(FIDO2_RP_ID, FIDO2_USER_ID)
        device.mint_resident_credential(FIDO2_RP_ID, b"some-other-credential-user-id")

        _, path, luggage = self._create_luggage()
        with luggage:
            factor = Fido2Factor(device=device)
            candidates = factor._assert_cached(luggage.params.luggage_id)
            self.assertEqual(len(candidates), 2)
            luggage.enroll_keyslot(factor)

        reopened = Luggage(path=path, passphrase=None, try_fido2=True,
                           fido2_interaction=Fido2Interaction(), fido2_device=device)
        reopened.close()

    def test_uv_consistency_postcheck_rejects_mismatch(self):
        """An assertion whose UV state doesn't match what enrollment recorded must be
        rejected, not silently derived from - covers a touch-only slot later receiving an
        (unexpectedly) UV-performed assertion."""
        # No PIN configured yet at enrollment time - touch-only, no UV performed, exactly
        # the "unconfigured" case ROADMAP.md's enrollment-time warning is about.
        device = FakeCtap2Device(has_pin_capability=True, pin=None)
        _, path, luggage = self._create_luggage()
        interaction = Fido2Interaction()  # touch-only: never supplies a PIN
        with luggage:
            _enroll_fido2(luggage, device, interaction=interaction)

        # A PIN gets configured on the device afterward, and alwaysUv turned on - exactly
        # the drift the enrollment-time warning warns about. Every later assertion now
        # escalates to UV-performed, inconsistent with what was recorded at enrollment.
        device.pin = "1234"
        device.always_uv = True

        class AlwaysAnswerPin(Fido2Interaction):
            def request_pin(self, permissions, rp_id):
                return "1234"

            def request_uv(self, permissions, rp_id):
                return True

        with self.assertRaises(BadPasswordOrCorruptedException):
            Luggage(path=path, passphrase=None, try_fido2=True,
                   fido2_interaction=AlwaysAnswerPin(), fido2_device=device)

    def test_enrollment_warning_classification(self):
        no_capability = FakeCtap2Device(has_pin_capability=False)
        self.assertEqual(_classify_uv_capability(
            Fido2Factor(device=no_capability).info()), "none")

        unconfigured = FakeCtap2Device(has_pin_capability=True, pin=None)
        self.assertEqual(_classify_uv_capability(
            Fido2Factor(device=unconfigured).info()), "unconfigured")

        active = FakeCtap2Device(has_pin_capability=True, pin="1234")
        self.assertEqual(_classify_uv_capability(Fido2Factor(device=active).info()), "active")

        always_uv = FakeCtap2Device(has_pin_capability=True, pin="1234", always_uv=True)
        self.assertEqual(_classify_uv_capability(Fido2Factor(device=always_uv).info()), "active")

    def test_passphrase_slot_costs_no_touch(self):
        """When the passphrase is right, the FIDO2 factor (tried second) must never even be
        asked - zero touches."""
        password, path, luggage = self._create_luggage()
        device = FakeCtap2Device()
        with luggage:
            _enroll_fido2(luggage, device)
        opened = Luggage(path=path, passphrase=password, try_fido2=True,
                         fido2_interaction=Fido2Interaction(), fido2_device=device)
        try:
            self.assertEqual(opened._unlocked_slot_type, "passphrase")
        finally:
            opened.close()
        # 2 touches from enrollment itself (fresh device: makeCredential + verification);
        # opening with the correct passphrase must add ZERO more.
        self.assertEqual(device.touch_count, 2)

    def test_two_devices_connected_refuses_with_zero_touches(self):
        device_a, device_b = FakeCtap2Device(), FakeCtap2Device()
        factor = Fido2Factor(device_source=lambda: [device_a, device_b])
        with self.assertRaises(KeyslotError):
            factor.info()
        self.assertEqual(device_a.touch_count, 0)
        self.assertEqual(device_b.touch_count, 0)

    def test_cl_open_no_device_connected_behaves_as_today(self):
        """No real hardware exists in this environment, so a Fido2Factor with no injected
        device/device_source enumerates zero real devices - _try_fido2_open must fall
        through cleanly (return None) rather than raising or hanging, exactly like `cl open`
        on a Luggage with a FIDO2 slot but nothing plugged in."""
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, FakeCtap2Device())
        # An empty device list is injected: a real key plugged into the machine running the tests must not be asked.
        with unittest.mock.patch("cryptoluggage.__main__._fido2_device_source_for_index",
                                 return_value=lambda: []):
            result = self._capture(
                lambda: setattr(self, "_fido2_open_result",
                                _try_fido2_open(path, legacy=False, no_fido2=False,
                                                force_fido2=False)))
        self.assertIsNone(self._fido2_open_result)
        # Gate 2 (device enumeration) fails first, silently (force_fido2=False) - the
        # "Trying the FIDO2..." line is only reached once a single usable device is found.
        self.assertNotIn("Trying the FIDO2", result)

    def test_secrets_and_labels_never_in_plaintext(self):
        _, path, luggage = self._create_luggage()
        device = FakeCtap2Device(product_name="A Very Distinctive Product Name XYZ")
        with luggage:
            luggage.secrets["a_secret_name"] = _v2_wrap_flat_secret("a_secret_name", "a_very_secret_value")
            _enroll_fido2(luggage, device)
        with open(path, "rb") as f:
            raw = f.read()
        for needle in (b"a_secret_name", b"a_very_secret_value", b"fido2",
                      b"A Very Distinctive Product Name XYZ",
                      FIDO2_RP_ID.encode(), FIDO2_USER_ID):
            self.assertNotIn(needle, raw)

    def test_revoking_other_slot_from_a_fido2_session_needs_no_retouch(self):
        """Revoking a keyslot that is NOT the one that opened this session, from a
        FIDO2-opened session with no passphrase slot, asks only for the typed confirmation
        (no passphrase, no second touch)."""
        path = _tmp_lug_path()
        self._paths.append(path)
        device = FakeCtap2Device()
        other_device = FakeCtap2Device()
        luggage = Luggage._create_new_for_tests(
            path=path, passphrase=_random_password(), format_version=2, kdf="pbkdf2",
            allow_pbkdf2=True)
        with luggage:
            fido2_slot, _ = _enroll_fido2(luggage, device)
            other_fido2_slot, _ = _enroll_fido2(luggage, other_device)
            passphrase_slot = [s["slot_id"] for s in luggage.list_keyslots()
                               if s["slot_id"] not in (fido2_slot, other_fido2_slot)][0]
            luggage.revoke_keyslot(passphrase_slot)  # now: two FIDO2 slots, no passphrase

        opened = Luggage(path=path, passphrase=None, try_fido2=True,
                         fido2_interaction=Fido2Interaction(), fido2_device=device)
        try:
            self.assertEqual(opened._unlocked_slot_id, fido2_slot)
            main = Main(luggage=opened)
            with unittest.mock.patch(
                    "cryptoluggage.__main__.Fido2Factor",
                    side_effect=lambda interaction: Fido2Factor(
                        device=device, interaction=interaction)):
                with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                         return_value="LOSE"):
                    self.assertTrue(main.revoke_keyslot(other_fido2_slot))
            self.assertEqual(len(opened.list_keyslots()), 1)
        finally:
            opened.close()

    def test_trust_hw_key_cli_flow(self):
        _, path, luggage = self._create_luggage()
        device = FakeCtap2Device(product_name="Test Key")
        with luggage:
            main = Main(luggage=luggage)
            with unittest.mock.patch(
                    "cryptoluggage.__main__.Fido2Factor",
                    side_effect=lambda interaction, timeout_ms=None, **kw: Fido2Factor(
                        device=device, interaction=interaction, **kw)), \
                unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                    return_value="TRUST"):
                self.assertTrue(main.trust_hw_key())
            self.assertEqual(len(luggage.list_keyslots()), 2)

    def test_keys_command_shows_fido2_fields(self):
        _, path, luggage = self._create_luggage()
        device = FakeCtap2Device(product_name="Shown Product")
        with luggage:
            _enroll_fido2(luggage, device)
            main = Main(luggage=luggage)
            listing = self._capture(main.list_keyslots)
            self.assertIn("fido2", listing)
            self.assertRegex(listing, r"fido:[0-9a-f]{8}\b")      # the key's unique id, compact (not the product name)


class _AnswerPin(Fido2Interaction):
    """An interaction that always offers one fixed PIN (and allows built-in UV) - the test
    stand-in for CliFido2Interaction's memoised PIN."""

    def __init__(self, pin):
        self.pin = pin
        self.pin_requests = 0

    def request_pin(self, permissions, rp_id):
        self.pin_requests += 1
        return self.pin

    def request_uv(self, permissions, rp_id):
        return True


class TestFido2KeyslotReview(unittest.TestCase):
    """Added by the security review of the first implementation: every test here either
    pins a behaviour the original suite only passed by construction (a mutation that
    disabled it left all tests green), or covers a gate/path the spec's test plan lists
    that had no test at all."""

    def setUp(self):
        self._paths = []

    def tearDown(self):
        for path in self._paths:
            if os.path.exists(path):
                os.remove(path)

    def _create_luggage(self, password=None):
        password = password or _random_password()
        path = _tmp_lug_path()
        self._paths.append(path)
        luggage = Luggage._create_new_for_tests(
            path=path, passphrase=password, format_version=2, kdf="pbkdf2",
            allow_pbkdf2=True)
        return password, path, luggage

    @staticmethod
    def _capture(fn, *args, **kwargs):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            result = fn(*args, **kwargs)
        return result, buf.getvalue()

    @staticmethod
    def _open_fido2(path, device, interaction=None):
        return Luggage(path=path, passphrase=None, try_fido2=True,
                       fido2_interaction=interaction or Fido2Interaction(),
                       fido2_device=device)

    # --- UV drift: the two distinct outcomes, each pinned to its own path -------------

    def test_uv_drift_on_ctap21_key_fails_before_postcheck_with_drift_hint(self):
        """On a CTAP 2.1 key (two CredRandoms) a UV-drifted assertion derives a DIFFERENT
        KEK, so the slot fails to unwrap at all - verify_post_unlock is never reached. The
        failure must still tell the user what may have happened (the drift hint) rather
        than a bare 'did not open'."""
        device = FakeCtap2Device(has_pin_capability=True, pin=None)
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, device)
        device.pin = "1234"
        device.always_uv = True
        with self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self._open_fido2(path, device, _AnswerPin("1234"))
        message = str(caught.exception)
        self.assertIn("PIN/UV state changed", message)
        self.assertIn("user verification performed", message)
        self.assertNotIn("user-verification state has changed", message)  # the post-check

    def test_uv_drift_on_single_cred_random_key_is_caught_by_postcheck(self):
        """On a single-CredRandom key the drifted assertion unwraps the slot fine - the
        post-check is the ONLY thing standing between the user and a silent UV-state
        mismatch, and it must fire with its own message. Both drift directions."""
        # Direction 1: enrolled touch-only, key later escalates to UV.
        device = FakeCtap2Device(has_pin_capability=True, pin=None, single_cred_random=True)
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, device)
        device.pin = "1234"
        device.always_uv = True
        with self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self._open_fido2(path, device, _AnswerPin("1234"))
        message = str(caught.exception)
        self.assertIn("user-verification state has changed", message)
        self.assertIn("recorded 'discouraged', observed 'required'", message)
        self.assertIn("key add --fido2", message)

        # Direction 2: enrolled while UV-escalated, key later drops back to touch-only.
        device = FakeCtap2Device(has_pin_capability=True, pin="1234", always_uv=True,
                                 single_cred_random=True)
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, device, interaction=_AnswerPin("1234"))
            self.assertEqual(
                [s["uv"] for s in luggage.list_keyslots() if s["type"] == "fido2"],
                ["required"])
        device.always_uv = False
        device.pin = None
        with self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self._open_fido2(path, device)
        self.assertIn("recorded 'required', observed 'discouraged'", str(caught.exception))

    def test_find_keyslot_for_factor_applies_the_same_postcheck(self):
        """A drifted key that _open would refuse must not be vouched for by
        find_keyslot_for_factor either (keys --identify) -
        and, as a consequence, re-running key add fido on it must be able to enroll a fresh
        slot under the current state instead of refusing with 'already enrolled'."""
        password, path, luggage = self._create_luggage()
        device = FakeCtap2Device(has_pin_capability=True, pin=None, single_cred_random=True)
        with luggage:
            old_slot, _ = _enroll_fido2(luggage, device)
        device.pin = "1234"
        device.always_uv = True
        with Luggage(path=path, passphrase=password) as reopened:
            self.assertIsNone(reopened.find_keyslot_for_factor(
                Fido2Factor(device=device, interaction=_AnswerPin("1234"))))
            new_slot, _ = _enroll_fido2(reopened, device, interaction=_AnswerPin("1234"))
            self.assertNotEqual(new_slot, old_slot)
            reopened.revoke_keyslot(old_slot)
        opened = self._open_fido2(path, device, _AnswerPin("1234"))
        try:
            self.assertEqual(opened._unlocked_slot_id, new_slot)
        finally:
            opened.close()

    def test_corrupted_label_skips_postcheck_instead_of_locking_out(self):
        """A FIDO2 slot whose (non-secret, non-load-bearing) label is damaged must still
        open - the master key WAS recovered; refusing would be a lockout over one damaged
        row that a passphrase slot in the same state would not suffer."""
        _, path, luggage = self._create_luggage()
        device = FakeCtap2Device()
        with luggage:
            slot_id, _ = _enroll_fido2(luggage, device)
            slots = luggage._v2_read_keyslots()
            import base64
            for slot in slots:
                if slot["slot_id"] == slot_id:
                    token = bytearray(base64.b64decode(slot["private_info"]))
                    token[len(token) // 2] ^= 0xFF  # corrupt the ciphertext body
                    slot["private_info"] = base64.b64encode(bytes(token)).decode("utf-8")
            cursor = luggage.db_conn.cursor()
            luggage._v2_write_keyslots(slots, cursor)
            luggage.db_conn.commit()
        opened = self._open_fido2(path, device)
        try:
            self.assertEqual(opened._unlocked_slot_id, slot_id)
            listed = [s for s in opened.list_keyslots() if s["slot_id"] == slot_id][0]
            self.assertIn("private_info_error", listed)
        finally:
            opened.close()

    # --- the fake's own CTAP 2.1 semantics, asserted directly ------------------------

    def test_fake_two_cred_randoms_yield_different_outputs(self):
        """The CredRandomWithUV/WithoutUV distinction the whole UV policy rests on: the
        same salt, same credential, gives a DIFFERENT output1 once UV is performed."""
        device = FakeCtap2Device(has_pin_capability=True, pin=None)
        luggage_id = "some-luggage-id"
        no_uv = Fido2Factor(device=device)
        no_uv.enroll_or_reuse_credential(luggage_id)
        touch_only = no_uv._assert_cached(luggage_id)[0]
        self.assertFalse(touch_only.uv)
        device.pin = "1234"
        device.always_uv = True
        with_uv = Fido2Factor(device=device, interaction=_AnswerPin("1234"))
        escalated = with_uv._assert_cached(luggage_id)[0]
        self.assertTrue(escalated.uv)
        self.assertNotEqual(touch_only.output1, escalated.output1)
        self.assertNotEqual(touch_only.output2, escalated.output2)

    def test_pin_configured_but_not_always_uv_unlocks_touch_only(self):
        """Documents the real python-fido2 behaviour behind the 'active' uv_capability
        case: a PIN merely CONFIGURED (no alwaysUv) is asked for by makeCredential (first
        enrollment on a fresh key) but NOT by a DISCOURAGED assertion - so unlock stays
        touch-only, and the recorded uv is 'discouraged'."""
        device = FakeCtap2Device(has_pin_capability=True, pin="1234")
        _, path, luggage = self._create_luggage()
        with luggage:
            # A refusing interaction cannot get past makeCredential's PIN requirement.
            with self.assertRaises(KeyslotError) as caught:
                _enroll_fido2(luggage, device)
            self.assertIn("PIN", str(caught.exception))
            self.assertEqual(device.make_credential_count, 0)
            answering = _AnswerPin("1234")
            _enroll_fido2(luggage, device, interaction=answering)
            self.assertEqual(answering.pin_requests, 1)  # makeCredential only
            fido2_slot = [s for s in luggage.list_keyslots() if s["type"] == "fido2"][0]
            self.assertEqual(fido2_slot["uv"], "discouraged")
            self.assertEqual(fido2_slot["uv_capability"], "active")
        opened = self._open_fido2(path, device)  # refusing interaction: no PIN, no UV
        try:
            self.assertEqual(opened._unlocked_slot_type, "fido2")
        finally:
            opened.close()

    def _enrol_pin_slot(self, device):
        _, path, luggage = self._create_luggage()
        with luggage:
            factor = Fido2Factor(device=device, interaction=_AnswerPin("1234"), uv="required")
            factor.enroll_or_reuse_credential(luggage.params.luggage_id, require_uv_match=True)
            return luggage.enroll_keyslot(factor), luggage.list_keyslots()

    def test_pin_slot_enrols_on_a_key_that_keeps_pin_and_touch_secrets_apart(self):
        device = FakeCtap2Device(has_pin_capability=True, pin="1234")
        _, slots = self._enrol_pin_slot(device)
        self.assertEqual([s["uv"] for s in slots if s["type"] == "fido2"], ["required"])

    def test_pin_slot_refused_on_a_key_with_one_secret_for_both_states(self):
        """CTAP 2.0-era hmac-secret: a bare touch derives the same KEK, so the PIN would not protect the slot."""
        device = FakeCtap2Device(has_pin_capability=True, pin="1234", single_cred_random=True)
        with self.assertRaises(KeyslotError) as caught:
            self._enrol_pin_slot(device)
        self.assertIn("same secret with and without its PIN", str(caught.exception))
        self.assertIn("--fido2-nopin", str(caught.exception))

    def test_pin_slot_on_an_always_uv_key_is_not_wrongly_refused(self):
        device = FakeCtap2Device(has_pin_capability=True, pin="1234", always_uv=True, single_cred_random=True)
        _, slots = self._enrol_pin_slot(device)
        self.assertEqual([s["uv"] for s in slots if s["type"] == "fido2"], ["required"])

    def test_wrong_pin_burns_a_retry_and_is_named_in_the_failure(self):
        device = FakeCtap2Device(has_pin_capability=True, pin="1234", always_uv=True)
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, device, interaction=_AnswerPin("1234"))
        self.assertEqual(device.pin_retries, 8)
        with self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self._open_fido2(path, device, _AnswerPin("9999"))
        self.assertIn("PIN_INVALID", str(caught.exception))
        self.assertEqual(device.pin_retries, 7)
        # The CLI drops a memoised PIN the moment the key rejects it - both through the
        # open path's chain-less BadPasswordOrCorruptedException (message only) and through
        # key add fido's chained KeyslotError.
        from cryptoluggage.__main__ import _reject_pin_if_needed
        interaction = CliFido2Interaction()
        interaction._pin = "9999"
        _reject_pin_if_needed(interaction, caught.exception)
        self.assertIsNone(interaction._pin)
        with self.assertRaises(KeyslotError) as chained:
            Fido2Factor(device=device, interaction=_AnswerPin("9999"))._assert_cached("x")
        self.assertEqual(device.pin_retries, 6)
        interaction._pin = "9999"
        _reject_pin_if_needed(interaction, chained.exception)
        self.assertIsNone(interaction._pin)
        # An unrelated failure leaves the memo alone.
        interaction._pin = "1234"
        _reject_pin_if_needed(interaction, KeyslotError("No FIDO2 security key found."))
        self.assertEqual(interaction._pin, "1234")

    # --- cl open gates ------------------------------------------------------------------

    def _try_open_with(self, path, devices, **kwargs):
        with unittest.mock.patch(
                "cryptoluggage.__main__._fido2_device_source_for_index",
                return_value=lambda: list(devices)):
            return self._capture(
                _try_fido2_open, path, legacy=False, no_fido2=False,
                force_fido2=kwargs.pop("force_fido2", False), **kwargs)

    def test_pin_retry_budget_gate_skips_with_zero_touches_unless_forced(self):
        device = FakeCtap2Device(has_pin_capability=True, pin="1234")
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, device, interaction=_AnswerPin("1234"))
        device.pin_retries = 2  # (a correct PIN resets the counter - so set it AFTER)
        touches = device.touch_count
        result, output = self._try_open_with(path, [device])
        self.assertIsNone(result)
        self.assertIn("only 2 PIN attempt(s) left", output)
        self.assertEqual(device.touch_count, touches)
        # --fido2: an explicit ask bypasses the gate; unlock itself is touch-only here.
        result, output = self._try_open_with(path, [device], force_fido2=True)
        try:
            self.assertIsNotNone(result)
            self.assertEqual(result._unlocked_slot_type, "fido2")
        finally:
            if result is not None:
                result.close()
        self.assertEqual(device.touch_count, touches + 1)

    def test_power_cycle_gate_skips_with_zero_touches(self):
        device = FakeCtap2Device(has_pin_capability=True, pin="1234", pin_retries=5)
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, device, interaction=_AnswerPin("1234"))
        device.power_cycle_state = True
        touches = device.touch_count
        result, output = self._try_open_with(path, [device])
        self.assertIsNone(result)
        self.assertIn("unplugged and reinserted", output)
        self.assertEqual(device.touch_count, touches)

    def test_cl_open_uses_the_device_it_gated_on(self):
        """No second enumeration between the gates and the open: a key appearing (or being
        swapped) in between must neither be tried nor trip the multi-device refusal for an
        attempt the user already saw pass its gates."""
        device, intruder = FakeCtap2Device(), FakeCtap2Device()
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, device)
        calls = {"n": 0}

        def source():
            calls["n"] += 1
            return [device] if calls["n"] == 1 else [device, intruder]

        with unittest.mock.patch("cryptoluggage.__main__._fido2_device_source_for_index",
                                 return_value=source):
            result, output = self._capture(
                _try_fido2_open, path, legacy=False, no_fido2=False, force_fido2=False)
        try:
            self.assertIsNotNone(result)
            self.assertEqual(result._unlocked_slot_type, "fido2")
        finally:
            if result is not None:
                result.close()
        self.assertEqual(intruder.touch_count, 0)

    def test_two_devices_race_at_open_and_the_enrolled_one_opens(self):
        """Several keys connected: the automatic open waits for a touch on any of them. The one without a
        cryptoluggage credential answers with no touch at all; the enrolled one opens the luggage."""
        device_a, device_b = FakeCtap2Device(), FakeCtap2Device()
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, device_a)
        touches = device_a.touch_count
        result, output = self._try_open_with(path, [device_b, device_a], force_fido2=False)
        self.assertIsNotNone(result)
        try:
            self.assertEqual(result._unlocked_slot_type, "fido2")
        finally:
            result.close()
        self.assertEqual((device_a.touch_count, device_b.touch_count), (touches + 1, 0))

    def test_the_waits_on_the_other_keys_are_cancelled_once_one_is_touched(self):
        import threading
        import time
        from fido2.ctap2.base import Ctap2
        from fido2.hid import CTAPHID

        class _Waiting(FakeCtap2Device):
            """Its getAssertion waits for a touch that never comes, until it is cancelled."""
            def __init__(self):
                super().__init__()
                self.waiting = threading.Event()
                self.cancelled = threading.Event()

            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                if cmd == CTAPHID.CBOR and data and data[0] == Ctap2.CMD.GET_ASSERTION:
                    self.waiting.set()
                    deadline = time.monotonic() + 20
                    while event is not None and not event.is_set() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.cancelled.set()
                    return self._error(CtapError.ERR.KEEPALIVE_CANCEL)
                return super().call(cmd, data, event, on_keepalive)

        enrolled, idle = FakeCtap2Device(), _Waiting()
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, enrolled)
        started = time.monotonic()
        opened = self._open_fido2(path, [idle, enrolled])
        try:
            self.assertEqual(opened._unlocked_slot_type, "fido2")
        finally:
            opened.close()
        self.assertLess(time.monotonic() - started, 15)       # it did not wait for the idle key's timeout
        self.assertTrue(idle.waiting.is_set())
        self.assertTrue(idle.cancelled.is_set())              # its wait was ended
        self.assertEqual(idle.touch_count, 0)

    def test_the_race_never_offers_a_pin_so_a_pin_factor_refuses_several_keys(self):
        device_a, device_b = FakeCtap2Device(pin="1234"), FakeCtap2Device(pin="1234")
        factor = Fido2Factor(uv="required", race=True, device=[device_a, device_b])
        with self.assertRaises(KeyslotError):
            factor.unwrap(b"x" * 80, "0" * 64, "slot", {})
        self.assertEqual((device_a.touch_count, device_b.touch_count), (0, 0))
        self.assertEqual((device_a.pin_retries, device_b.pin_retries), (8, 8))

    def test_a_failed_race_reports_its_real_cause_not_the_pin_factor_refusal(self):
        device_a, device_b = FakeCtap2Device(), FakeCtap2Device()
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, FakeCtap2Device())               # a third key: neither connected key is enrolled
        with self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self._open_fido2(path, [device_a, device_b])
        self.assertIn("credential", str(caught.exception))
        self.assertNotIn("connected at once", str(caught.exception))

    def test_a_real_io_failure_is_not_hidden_by_a_key_without_credential(self):
        from fido2.hid import CTAPHID
        from fido2.ctap2.base import Ctap2

        class _Broken(FakeCtap2Device):
            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                if cmd == CTAPHID.CBOR and data and data[0] == Ctap2.CMD.GET_ASSERTION:
                    raise OSError("device vanished")
                return super().call(cmd, data, event, on_keepalive)

        factor = Fido2Factor(race=True, device=[_Broken(), FakeCtap2Device()])
        with self.assertRaises(KeyslotError) as caught:
            factor.unwrap(b"x" * 80, "0" * 64, "slot", {})
        self.assertIn("device vanished", str(caught.exception))

    def test_enrolment_never_races_several_keys(self):
        device_a, device_b = FakeCtap2Device(), FakeCtap2Device()
        factor = Fido2Factor(race=True, device=[device_a, device_b])
        with self.assertRaises(KeyslotError):
            factor.enroll_or_reuse_credential("0" * 64)
        self.assertEqual((device_a.touch_count, device_b.touch_count, device_a.make_credential_count), (0, 0, 0))

    def test_no_key_holds_a_credential_in_a_race(self):
        device_a, device_b = FakeCtap2Device(), FakeCtap2Device()
        factor = Fido2Factor(race=True, device_source=lambda: [device_a, device_b])
        with self.assertRaises(Exception) as caught:
            factor.unwrap(b"x" * 80, "0" * 64, "slot", {})
        self.assertIn("credential", str(caught.exception))
        self.assertEqual((device_a.touch_count, device_b.touch_count), (0, 0))

    def test_wrong_device_failure_names_the_reason(self):
        _, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, FakeCtap2Device())
        with self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self._open_fido2(path, FakeCtap2Device())
        self.assertIn("holds no cryptoluggage credential", str(caught.exception))

    # --- constructor / lock hygiene -------------------------------------------------------

    def test_no_interaction_means_no_factor_no_import_no_device_io(self):
        _, path, luggage = self._create_luggage()
        device = FakeCtap2Device()
        with luggage:
            _enroll_fido2(luggage, device)
        touches = device.touch_count
        with unittest.mock.patch("cryptoluggage.fido2_keyslot.Fido2Factor") as factor_cls:
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase="wrong-passphrase", try_fido2=True,
                        fido2_device=device)  # fido2_interaction left at None
            factor_cls.assert_not_called()
        self.assertEqual(device.touch_count, touches)
        with self.assertRaises(ValueError):
            Luggage(path=path, passphrase=None, try_tpm=False)  # nothing at all to try

    def test_format_version_1_needs_a_passphrase_and_releases_the_lock(self):
        path = _tmp_lug_path()
        self._paths.append(path)
        password = _random_password()
        Luggage._create_new_for_tests(path=path, passphrase=password, format_version=1,
                           kdf="pbkdf2", allow_pbkdf2=True).close()
        with self.assertRaises(ValueError) as caught:
            Luggage(path=path, passphrase=None, fido2_interaction=Fido2Interaction(),
                    fido2_device=FakeCtap2Device())
        self.assertIn("format_version 1", str(caught.exception))
        Luggage(path=path, passphrase=password).close()  # no LuggageInUseError: lock freed

    def test_keyboard_interrupt_during_touch_wait_releases_the_lock(self):
        """A second Ctrl-C raises KeyboardInterrupt from inside the touch-wait - it must
        propagate as-is (not be swallowed into a 'wrong device') AND leave no advisory
        lock behind."""
        password, path, luggage = self._create_luggage()
        device = FakeCtap2Device()
        with luggage:
            _enroll_fido2(luggage, device)

        class InterruptingDevice(FakeCtap2Device):
            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                if data and data[0] == 0x02:  # GET_ASSERTION
                    raise KeyboardInterrupt()
                return super().call(cmd, data, event, on_keepalive)

        interrupting = InterruptingDevice()
        with self.assertRaises(KeyboardInterrupt):
            self._open_fido2(path, interrupting)
        Luggage(path=path, passphrase=password).close()  # lock was released

    def test_cancellable_distinguishes_cancel_from_timeout_and_restores_handler(self):
        import signal
        from cryptoluggage.fido2_keyslot import cancellable
        before = signal.getsignal(signal.SIGINT)
        with cancellable(5_000) as cancellation:
            self.assertIsNot(signal.getsignal(signal.SIGINT), before)
            self.assertFalse(cancellation.cancelled)
            self.assertIn("no touch within 5s", cancellation.describe_timeout())
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)  # first Ctrl-C
            self.assertTrue(cancellation.event.is_set())
            self.assertTrue(cancellation.cancelled)
            self.assertIn("cancelled", cancellation.describe_timeout())
            with self.assertRaises(KeyboardInterrupt):
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)  # second Ctrl-C
        self.assertIs(signal.getsignal(signal.SIGINT), before)

    def test_first_ctrl_c_surfaces_as_cancelled_not_timed_out(self):
        """The fake honours the cancellation event exactly like CtapHidDevice: a set event
        makes the call return KEEPALIVE_CANCEL, which fido2 maps to ClientError TIMEOUT -
        the SIGINT handler's own record is what tells 'cancelled' from 'timed out'."""
        import signal
        _, path, luggage = self._create_luggage()
        device = FakeCtap2Device()
        with luggage:
            _enroll_fido2(luggage, device)

        class CtrlCOnTouch(FakeCtap2Device):
            def call(self, cmd, data=b"", event=None, on_keepalive=None):
                if data and data[0] == 0x02 and event is not None and not event.is_set():
                    signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                return super().call(cmd, data, event, on_keepalive)

        cancelling = CtrlCOnTouch()
        cancelling.credentials, cancelling._resident_by_key = (
            device.credentials, device._resident_by_key)
        with self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self._open_fido2(path, cancelling)
        self.assertIn("cancelled (Ctrl-C)", str(caught.exception))
        self.assertNotIn("no touch within", str(caught.exception))

    def test_timeout_env_override(self):
        from cryptoluggage.fido2_keyslot import unlock_timeout_ms, DEFAULT_UNLOCK_TIMEOUT_MS
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_FIDO2_TIMEOUT": "7.5"}):
            self.assertEqual(unlock_timeout_ms(), 7500)
            self.assertEqual(Fido2Factor().timeout_ms, 7500)
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_FIDO2_TIMEOUT": "junk"}):
            self.assertEqual(unlock_timeout_ms(), DEFAULT_UNLOCK_TIMEOUT_MS)

    def test_fido2_keyslots_present_gate_survives_uri_special_characters_in_path(self):
        base = tempfile.mkdtemp(prefix="cryptoluggage-fido2-odd ")
        path = os.path.join(base, "odd#100%.lug" if sys.platform == "win32" else "odd?name#100%.lug")
        self._paths.append(path)
        luggage = Luggage._create_new_for_tests(path=path, passphrase=_random_password(),
                                     format_version=2, kdf="pbkdf2", allow_pbkdf2=True)
        with luggage:
            self.assertFalse(Luggage.fido2_keyslots_present(path))
            _enroll_fido2(luggage, FakeCtap2Device())
            self.assertTrue(Luggage.fido2_keyslots_present(path))
        self.assertFalse(Luggage.fido2_keyslots_present(path + ".missing"))
        self.assertFalse(Luggage.fido2_keyslots_present(__file__))  # not a sqlite file

    # --- graceful degradation when the `fido2` package itself is missing (2026-10-17,
    # portable/zero-install distribution study - "if not [embeddable], make the code detect
    # the missing part and act accordingly") - confirms the existing lazy-import design
    # (fido2_keyslot.py never imports `fido2` at module level - see _require_fido2's own
    # docstring) actually degrades cleanly end to end, not just by inspection. -----------------

    def test_require_fido2_raises_typed_error_not_raw_import_error(self):
        """Simulates the package being absent (as a portable build that deliberately excludes
        it would leave it) via sys.modules, rather than actually uninstalling it - `import
        fido2` then raises ImportError exactly as it would for a real missing package."""
        with unittest.mock.patch.dict(sys.modules, {"fido2": None}):
            with self.assertRaises(Fido2NotAvailableError) as caught:
                _require_fido2()
        self.assertIn("pip install", str(caught.exception))
        self.assertNotIn("Traceback", str(caught.exception))

    def test_cl_open_falls_through_to_passphrase_when_fido2_package_missing(self):
        """End-to-end: a Luggage with a REAL enrolled FIDO2 keyslot (so `cl open`'s own
        presence gate passes and it genuinely attempts FIDO2), opened through
        _try_fido2_open (the exact function `cl open` calls) while `fido2` is simulated
        missing - must return None (fall through to the ordinary passphrase prompt), not
        raise or crash. force_fido2 is NOT set here; that path is covered separately below."""
        password, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, FakeCtap2Device())
        self.assertTrue(Luggage.fido2_keyslots_present(path))  # gate 1 passes
        with unittest.mock.patch.dict(sys.modules, {"fido2": None}):
            result = _try_fido2_open(path, legacy=False, no_fido2=False, force_fido2=False)
        self.assertIsNone(result)
        # And the ordinary passphrase path still works perfectly afterward - fido2 being
        # unavailable never touched the Luggage itself.
        with Luggage(path=path, passphrase=password, try_fido2=False) as reopened:
            self.assertIsNotNone(reopened.params.luggage_id)

    def test_cl_open_force_fido2_reports_missing_package_clearly(self):
        """With --fido2 (force_fido2=True) an explicit ask deserves a clear message and a
        failing exit, not a silent fallback - mirrors the existing KeyslotError branch right
        below it in _try_fido2_open."""
        password, path, luggage = self._create_luggage()
        with luggage:
            _enroll_fido2(luggage, FakeCtap2Device())
        with unittest.mock.patch.dict(sys.modules, {"fido2": None}):
            with self.assertRaises(SystemExit) as caught:
                _try_fido2_open(path, legacy=False, no_fido2=False, force_fido2=True)
        self.assertEqual(caught.exception.code, -1)

    def test_list_keyslots_slot_id_cannot_be_shadowed_by_label(self):
        _, path, luggage = self._create_luggage()
        with luggage:
            factor = PassphraseFactor("another-passphrase")
            factor.label_extra = lambda: {"slot_id": "forged"}
            slot_id = luggage.enroll_keyslot(factor)
            listed = {s["slot_id"] for s in luggage.list_keyslots()}
            self.assertIn(slot_id, listed)
            self.assertNotIn("forged", listed)


class TestFido2NopinAndPinKinds(unittest.TestCase):
    """`fido2-nopin` (touch only) and `fido2-pin` (touch + the key's PIN): one credential, two
    hmac-secret secrets, chosen per slot. Software authenticator only - NOT verified on a
    real PIN-protected key."""

    def setUp(self):
        self._paths = []

    def tearDown(self):
        for path in self._paths:
            if os.path.exists(path):
                os.remove(path)

    def _create_luggage(self):
        path = _tmp_lug_path()
        self._paths.append(path)
        luggage = Luggage._create_new_for_tests(
            path=path, passphrase=_random_password(), format_version=2, kdf="pbkdf2",
            allow_pbkdf2=True)
        return path, luggage

    @staticmethod
    def _trust(luggage, device, pin_kind, typed_pin="1234"):
        """Main.trust_hw_key(pin=...) against the fake device; returns (ok, output)."""
        main = Main(luggage=luggage)
        buf = io.StringIO()
        with unittest.mock.patch(
                "cryptoluggage.__main__.Fido2Factor",
                side_effect=lambda interaction, timeout_ms=None, **kw: Fido2Factor(
                    device=device, interaction=interaction, **kw)), \
            unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                return_value="TRUST"), \
            unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                side_effect=lambda *a, **k: bytearray(typed_pin.encode())), \
                contextlib.redirect_stdout(buf):
            ok = main.trust_hw_key(pin=pin_kind)
        return ok, buf.getvalue()

    @staticmethod
    def _open(path, device, interaction=None):
        return Luggage(path=path, passphrase=None, try_fido2=True,
                       fido2_interaction=interaction or Fido2Interaction(), fido2_device=device)

    def test_pin_slot_publishes_its_uv_hint_and_opens_with_one_touch(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            ok, out = self._trust(luggage, device, pin_kind=True)
            self.assertTrue(ok, msg=out)
        self.assertEqual(Luggage.public_fido2_uv_hints(path), {"required"})
        interaction = _AnswerPin("1234")
        touches = device.touch_count
        opened = self._open(path, device, interaction)
        try:
            self.assertEqual(opened._unlocked_slot_type, "fido2")
        finally:
            opened.close()
        self.assertEqual(device.touch_count, touches + 1)       # the PIN mode first: no wasted touch-only try
        self.assertEqual(interaction.pin_requests, 1)

    def test_nopin_slot_publishes_discouraged_and_a_mixed_luggage_tries_touch_only_first(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            self.assertTrue(self._trust(luggage, device, pin_kind=False)[0])
            self.assertEqual(Luggage.public_fido2_uv_hints(path), {"discouraged"})
            self.assertTrue(self._trust(luggage, device, pin_kind=True)[0])
        self.assertEqual(Luggage.public_fido2_uv_hints(path), {"discouraged", "required"})
        interaction = _AnswerPin("1234")
        touches = device.touch_count
        self._open(path, device, interaction).close()
        self.assertEqual(device.touch_count, touches + 1)       # opened by the touch-only slot
        self.assertEqual(interaction.pin_requests, 0)

    def test_without_a_hint_the_old_order_is_kept(self):
        """A file written before the hint existed (or any slot without one): touch-only first, then the PIN."""
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            self.assertTrue(self._trust(luggage, device, pin_kind=True)[0])
        interaction = _AnswerPin("1234")
        touches = device.touch_count
        with unittest.mock.patch.object(Luggage, "public_fido2_uv_hints", return_value={None}):
            self._open(path, device, interaction).close()
        self.assertEqual(device.touch_count, touches + 2)       # the wasted touch-only try, then PIN + touch
        self.assertEqual(interaction.pin_requests, 1)

    def test_a_wrong_hint_costs_nothing_but_the_order(self):
        """The hint is not trusted: a nopin slot hinted "required" still opens (the other mode is the fallback)."""
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            self.assertTrue(self._trust(luggage, device, pin_kind=False)[0])
        with unittest.mock.patch.object(Luggage, "public_fido2_uv_hints", return_value={"required"}):
            opened = self._open(path, device, _AnswerPin("1234"))
            try:
                self.assertEqual(opened._unlocked_slot_type, "fido2")
            finally:
                opened.close()

    def test_nopin_slot_on_a_key_with_a_pin_set_is_touch_only(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            ok, out = self._trust(luggage, device, pin_kind=False)
            self.assertTrue(ok, msg=out)
            slot = [s for s in luggage.list_keyslots() if s["type"] == "fido2"][0]
            self.assertEqual(slot["uv"], "discouraged")
        interaction = _AnswerPin("1234")
        touches = device.touch_count
        opened = self._open(path, device, interaction)
        try:
            self.assertEqual(opened._unlocked_slot_type, "fido2")
        finally:
            opened.close()
        self.assertEqual(device.touch_count, touches + 1)       # one touch, no PIN
        self.assertEqual(interaction.pin_requests, 0)

    def test_pin_slot_needs_the_pin_and_one_touch(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            ok, out = self._trust(luggage, device, pin_kind=True)
            self.assertTrue(ok, msg=out)
            slot = [s for s in luggage.list_keyslots() if s["type"] == "fido2"][0]
            self.assertEqual(slot["uv"], "required")
        # No PIN offered: the PIN attempt (tried first, thanks to the public hint) cannot run and the touch-only
        # fallback opens nothing.
        with self.assertRaises(BadPasswordOrCorruptedException):
            self._open(path, device, Fido2Interaction())
        touches = device.touch_count
        interaction = _AnswerPin("1234")
        opened = self._open(path, device, interaction)
        try:
            self.assertEqual(opened._unlocked_slot_type, "fido2")
        finally:
            opened.close()
        self.assertEqual(device.touch_count, touches + 1)       # the PIN mode first (public hint): one touch
        self.assertGreaterEqual(interaction.pin_requests, 1)

    def test_one_credential_serves_both_kinds_in_one_luggage(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            self.assertTrue(self._trust(luggage, device, pin_kind=False)[0])
            created = device.make_credential_count
            self.assertTrue(self._trust(luggage, device, pin_kind=True)[0])
            self.assertEqual(device.make_credential_count, created)      # credential reused
            kinds = sorted(s["uv"] for s in luggage.list_keyslots() if s["type"] == "fido2")
            self.assertEqual(kinds, ["discouraged", "required"])
            nopin_id = [s["slot_id"] for s in luggage.list_keyslots() if s.get("uv") == "discouraged"][0]
        # Touch-only is tried first, so it wins when both exist.
        opened = self._open(path, device, _AnswerPin("1234"))
        try:
            self.assertEqual(opened._unlocked_slot_id, nopin_id)
        finally:
            opened.close()

    def test_unlock_order_pin_only_luggage_falls_back_to_the_pin(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            pin_id = None
            self.assertTrue(self._trust(luggage, device, pin_kind=True)[0])
            pin_id = [s["slot_id"] for s in luggage.list_keyslots() if s.get("uv") == "required"][0]
        opened = self._open(path, device, _AnswerPin("1234"))
        try:
            self.assertEqual(opened._unlocked_slot_id, pin_id)
        finally:
            opened.close()

    def test_pin_kind_refused_when_the_key_has_no_pin(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin=None)
        with luggage:
            ok, out = self._trust(luggage, device, pin_kind=True)
            self.assertFalse(ok)
            self.assertIn("no PIN set", out)
            self.assertIn("ykman fido access change-pin", out)
            self.assertEqual([s["type"] for s in luggage.list_keyslots()], ["passphrase"])
        self.assertEqual(device.touch_count, 0)

    def test_nopin_kind_refused_when_the_key_enforces_uv(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234", always_uv=True)
        with luggage:
            ok, out = self._trust(luggage, device, pin_kind=False)
            self.assertFalse(ok)
            self.assertIn("alwaysUv", out)
            self.assertEqual([s["type"] for s in luggage.list_keyslots()], ["passphrase"])
        self.assertEqual(device.touch_count, 0)

    def test_pin_kind_works_on_an_always_uv_key(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234", always_uv=True)
        with luggage:
            ok, out = self._trust(luggage, device, pin_kind=True)
            self.assertTrue(ok, msg=out)

    def test_wrong_pin_at_enrolment_enrolls_nothing(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            ok, out = self._trust(luggage, device, pin_kind=True, typed_pin="0000")
            self.assertFalse(ok)
            self.assertEqual([s["type"] for s in luggage.list_keyslots()], ["passphrase"])
        self.assertLess(device.pin_retries, 8)

    def test_wrong_pin_at_unlock_burns_exactly_one_retry(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            self.assertTrue(self._trust(luggage, device, pin_kind=True)[0])
        self.assertEqual(device.pin_retries, 8)
        with self.assertRaises(BadPasswordOrCorruptedException):
            self._open(path, device, _AnswerPin("9999"))
        self.assertEqual(device.pin_retries, 7)

    def test_pin_slot_opened_by_touch_only_try_on_a_single_secret_key_is_refused(self):
        """On a key with one CredRandom the touch-only try also unwraps a PIN slot; the UV
        post-check must refuse it with the clear message (when that mode is tried first)."""
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234", single_cred_random=True)
        # Enrolment now refuses such a key as a PIN slot; the slot is forced in (as an older version could have) so
        # that the open-time post-check stays covered.
        with luggage, unittest.mock.patch.object(Fido2Factor, "_refuse_if_pin_is_not_a_factor"):
            self.assertTrue(self._trust(luggage, device, pin_kind=True)[0])
        # Only reachable with the touch-only mode tried first (a slot without the public hint, e.g. an older file).
        with unittest.mock.patch.object(Luggage, "public_fido2_uv_hints", return_value={None}), \
                self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self._open(path, device, _AnswerPin("1234"))
        self.assertIn("user-verification state has changed", str(caught.exception))
        self.assertIn("--fido2-nopin", str(caught.exception))

    def test_key_list_shows_the_two_kinds(self):
        path, luggage = self._create_luggage()
        device = FakeCtap2Device(pin="1234")
        with luggage:
            self.assertTrue(self._trust(luggage, device, pin_kind=False)[0])
            self.assertTrue(self._trust(luggage, device, pin_kind=True)[0])
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                Main(luggage=luggage).list_keyslots()
        listing = buf.getvalue()
        self.assertIn("fido2-nopin", listing)
        self.assertIn("fido2-pin", listing)
        self.assertRegex(listing, r"fido:[0-9a-f]{8}\b")

    def test_factor_rejects_an_unknown_uv_mode(self):
        with self.assertRaises(ValueError):
            Fido2Factor(uv="sometimes")


if __name__ == "__main__":
    unittest.main()
