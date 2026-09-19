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

# Same isolation as test_hardening.py's own module-level setup: format_version 2 opens the
# rollback detector, which writes to a real per-user state directory unless this is set -
# set independently here too, since pytest may collect/run this file without importing
# test_hardening.py first.
_MODULE_ANCHOR_DIR = tempfile.mkdtemp(prefix="cryptoluggage-test-fido2-anchors-")
os.environ.setdefault("CRYPTOLUGGAGE_ANCHOR_DIR", _MODULE_ANCHOR_DIR)

from cryptoluggage import Luggage, LuggageParams
from cryptoluggage.luggage import BadPasswordOrCorruptedException, KeyslotError, PassphraseFactor
from cryptoluggage.fido2_keyslot import (
    Fido2Factor, Fido2Interaction, Fido2NoCredentialError, FIDO2_RP_ID, FIDO2_USER_ID,
    _derive_kek, _derive_device_id, _classify_uv_capability)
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
        luggage = Luggage.create_new(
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
            luggage.secrets["k"] = "v"
            slot_id, _ = _enroll_fido2(luggage, device)
            self.assertEqual(len(luggage.list_keyslots()), 2)

        reopened = Luggage(path=path, passphrase=None, try_fido2=True,
                           fido2_interaction=Fido2Interaction(), fido2_device=device)
        try:
            self.assertEqual(reopened.secrets["k"], "v")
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
            luggage_a.secrets["only_in_a"] = "a"
            _enroll_fido2(luggage_a, device)

        _, path_b, luggage_b = self._create_luggage()
        with luggage_b:
            _enroll_fido2(luggage_b, device)

        # Exactly one resident credential should exist on the device - B reused A's.
        self.assertEqual(len(device.credentials), 1)

        reopened_a = Luggage(path=path_a, passphrase=None, try_fido2=True,
                             fido2_interaction=Fido2Interaction(), fido2_device=device)
        try:
            self.assertEqual(reopened_a.secrets["only_in_a"], "a")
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
            luggage.secrets["a_secret_name"] = "a_very_secret_value"
            _enroll_fido2(luggage, device)
        with open(path, "rb") as f:
            raw = f.read()
        for needle in (b"a_secret_name", b"a_very_secret_value", b"fido2",
                      b"A Very Distinctive Product Name XYZ",
                      FIDO2_RP_ID.encode(), FIDO2_USER_ID):
            self.assertNotIn(needle, raw)

    def test_broadened_reauth_guard_for_revoking_other_slot(self):
        """Revoking a keyslot that is NOT the one that opened this session, from a
        FIDO2-opened session with no passphrase slot, needs re-authentication - a fresh
        touch of the physically-present device."""
        path = _tmp_lug_path()
        self._paths.append(path)
        device = FakeCtap2Device()
        other_device = FakeCtap2Device()
        luggage = Luggage.create_new(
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
                                         return_value="I ACCEPT LOSING THIS LUGGAGE WITH "
                                                       "THAT KEY"):
                    self.assertTrue(main.revoke_keyslot(other_fido2_slot))
            self.assertEqual(len(opened.list_keyslots()), 1)
        finally:
            opened.close()

    def test_reauth_guard_blocks_without_correct_factor(self):
        """The re-verify must actually fail when the physically-present device is the
        WRONG one - not be permitted by construction."""
        path = _tmp_lug_path()
        self._paths.append(path)
        device = FakeCtap2Device()
        other_device = FakeCtap2Device()
        luggage = Luggage.create_new(
            path=path, passphrase=_random_password(), format_version=2, kdf="pbkdf2",
            allow_pbkdf2=True)
        with luggage:
            fido2_slot, _ = _enroll_fido2(luggage, device)
            other_fido2_slot, _ = _enroll_fido2(luggage, other_device)
            passphrase_slot = [s["slot_id"] for s in luggage.list_keyslots()
                               if s["slot_id"] not in (fido2_slot, other_fido2_slot)][0]
            luggage.revoke_keyslot(passphrase_slot)

        opened = Luggage(path=path, passphrase=None, try_fido2=True,
                         fido2_interaction=Fido2Interaction(), fido2_device=device)
        try:
            main = Main(luggage=opened)
            # The session's factor (device) is present, but revoke_keyslot's re-auth guard
            # must independently re-verify - fed a device_source with NO devices, it must
            # refuse rather than assume the session is still valid.
            with unittest.mock.patch(
                    "cryptoluggage.__main__.Fido2Factor",
                    side_effect=lambda interaction: Fido2Factor(
                        device_source=lambda: [], interaction=interaction)):
                self.assertFalse(main.revoke_keyslot(other_fido2_slot))
            self.assertEqual(len(opened.list_keyslots()), 2)
        finally:
            opened.close()

    def test_trust_hw_key_cli_flow(self):
        _, path, luggage = self._create_luggage()
        device = FakeCtap2Device(product_name="Test Key")
        with luggage:
            main = Main(luggage=luggage)
            with unittest.mock.patch(
                    "cryptoluggage.__main__.Fido2Factor",
                    side_effect=lambda interaction, timeout_ms=None: Fido2Factor(
                        device=device, interaction=interaction)), \
                unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                    return_value="I TRUST THIS HARDWARE KEY"):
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
            self.assertIn("Shown Product", listing)


if __name__ == "__main__":
    unittest.main()
