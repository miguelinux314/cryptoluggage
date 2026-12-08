#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A FIDO2 key through the Windows WebAuthn API (cryptoluggage/fido2_windows.py), played on Linux against the software
authenticator behind a stand-in for python-fido2's WindowsClient (fake_windows_webauthn.py).

What this shows: the Windows route asks the key the very same question as the HID route (same RP ID, same raw salts, same
KEK), so a key enrolled by one opens the luggages of the other; it never creates a credential; and everything that
Windows does not give (the device list, GET_INFO, PIN retries) is handled. What it does NOT show: that webauthn.dll answers
as the stand-in does. That needs a Windows machine and a key: see the checklist in windows-proposal.md."""
import contextlib
import io
import os
import sys
import tempfile
import types
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import isolated_env  # noqa: F401, E402

_ANCHOR = tempfile.mkdtemp(prefix="cryptoluggage-test-winfido2-anchors-")
os.environ.setdefault("CRYPTOLUGGAGE_ANCHOR_DIR", _ANCHOR)

import cryptoluggage  # noqa: E402
from cryptoluggage import Luggage, LuggageParams, fido2_windows, hostos  # noqa: E402
from cryptoluggage.luggage import KeyslotError  # noqa: E402
from cryptoluggage.fido2_keyslot import (  # noqa: E402
    Fido2Factor, Fido2Interaction, FIDO2_RP_ID, _kek_salt, _device_id_salt, _classify_uv_capability)
from cryptoluggage import __main__ as cli  # noqa: E402

from fake_fido2 import FakeCtap2Device  # noqa: E402
from fake_windows_webauthn import windows_device  # noqa: E402

PIN = "1234"


class WindowsFido2Case(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="cl-winfido2-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.folder, True))

    def luggage(self, name="a.lug"):
        return Luggage._create_new_for_tests(path=os.path.join(self.folder, name), passphrase="pw-" + name,
                                             format_version=2, kdf="pbkdf2", allow_pbkdf2=True)

    def enrol_with_hid(self, luggage, key, uv="discouraged"):
        """What `cl key add --fido2-*` does on Linux (the HID route): finds or creates the credential, enrols the slot."""
        factor = Fido2Factor(device=key, interaction=Fido2Interaction(), uv=uv)
        factor.enroll_or_reuse_credential(luggage.params.luggage_id)
        return luggage.enroll_keyslot(factor)

    def open_with(self, path, device, **kwargs):
        return Luggage(path=path, passphrase=None, try_fido2=True, try_tpm=False, fido2_interaction=Fido2Interaction(),
                       fido2_device=device, **kwargs)


class TestSameKeyOpensTheSameLuggage(WindowsFido2Case):
    def test_a_key_enrolled_over_hid_opens_through_windows(self):
        key = FakeCtap2Device(pin=None)
        lug = self.luggage()
        with lug:
            lug.secrets["k"] = "v"
            self.enrol_with_hid(lug, key)
            path, luggage_id = lug.path, lug.params.luggage_id
        clients = []
        reopened = self.open_with(path, windows_device(key, clients=clients))
        try:
            self.assertEqual(reopened.secrets["k"], "v")
        finally:
            reopened.close()
        self.assertEqual(len(clients), 1)
        (asked,) = clients[0].assertions
        self.assertEqual(asked["rpId"], FIDO2_RP_ID)
        self.assertEqual(asked["extensions"], {"hmacGetSecret": {"salt1": _kek_salt(luggage_id),
                                                                  "salt2": _device_id_salt()}})
        self.assertEqual(asked["userVerification"], "discouraged")
        self.assertEqual(clients[0].credential_creations, [])
        self.assertEqual(key.make_credential_count, 1)          # the one of the HID enrolment

    def test_a_pin_key_slot_opens_through_windows_which_asks_the_pin_itself(self):
        key = FakeCtap2Device(pin=PIN)
        lug = self.luggage()
        with lug:
            lug.secrets["k"] = "v"
            factor = Fido2Factor(device=key, uv="required", interaction=unittest.mock.Mock(
                request_pin=lambda *a: PIN, prompt_up=lambda: None, request_uv=lambda *a: False))
            factor.enroll_or_reuse_credential(lug.params.luggage_id, require_uv_match=True)
            lug.enroll_keyslot(factor)
            path = lug.path
        reopened = self.open_with(path, windows_device(key, pin=PIN))
        try:
            self.assertEqual(reopened.secrets["k"], "v")
        finally:
            reopened.close()

    def test_enrolling_a_second_luggage_through_windows_reuses_the_credential_and_opens_over_hid(self):
        key = FakeCtap2Device(pin=None)
        first = self.luggage("first.lug")
        with first:
            self.enrol_with_hid(first, key)
        second = self.luggage("second.lug")
        with second:
            second.secrets["k"] = "from-windows"
            device = windows_device(key)
            factor = Fido2Factor(device=device, interaction=Fido2Interaction())
            result = factor.enroll_or_reuse_credential(second.params.luggage_id, require_uv_match=True)
            self.assertEqual(result, {"created": False})
            second.enroll_keyslot(factor)
            path = second.path
        self.assertEqual(key.make_credential_count, 1)          # still only the first one's
        reopened = self.open_with(path, key)                    # and the other way round: the HID route
        try:
            self.assertEqual(reopened.secrets["k"], "from-windows")
        finally:
            reopened.close()

    def test_the_label_does_not_pretend_to_know_the_key(self):
        key = FakeCtap2Device(pin=None)
        lug = self.luggage()
        with lug:
            self.enrol_with_hid(lug, key)
            factor = Fido2Factor(device=windows_device(key), interaction=Fido2Interaction())
            factor.enroll_or_reuse_credential(lug.params.luggage_id)
            extra = factor.label_extra()
        self.assertEqual(extra["aaguid"], "unknown")
        self.assertEqual(extra["uv_capability"], "unknown")
        self.assertEqual(extra["rp_id"], FIDO2_RP_ID)
        self.assertEqual(_classify_uv_capability(windows_device(key).info), "unknown")


class TestACredentialIsNeverCreatedThroughWindows(WindowsFido2Case):
    def test_a_key_without_the_credential_is_refused_and_untouched(self):
        key = FakeCtap2Device(pin=None)
        clients = []
        lug = self.luggage()
        with lug:
            factor = Fido2Factor(device=windows_device(key, clients=clients), interaction=Fido2Interaction())
            with self.assertRaises(KeyslotError) as raised:
                factor.enroll_or_reuse_credential(lug.params.luggage_id)
            self.assertIn("0x80090011", str(raised.exception))                  # what Windows said, shown as it is
            self.assertEqual(clients[0].credential_creations, [])
            self.assertEqual(key.make_credential_count, 0)
            self.assertEqual(len(key.credentials), 0)
            self.assertEqual(len(lug.list_keyslots()), 1)

    def test_even_when_asked_directly(self):
        key = FakeCtap2Device(pin=None)
        clients = []
        factor = Fido2Factor(device=windows_device(key, clients=clients), interaction=Fido2Interaction())
        factor.info()
        with self.assertRaises(KeyslotError) as raised:
            factor._create_credential()
        self.assertIn("never creates", str(raised.exception))
        self.assertEqual(clients[0].credential_creations, [])
        self.assertEqual(key.make_credential_count, 0)

    def test_a_cancelled_prompt_is_a_failure_not_a_missing_credential(self):
        key = FakeCtap2Device(pin=None)
        lug = self.luggage()
        with lug:
            self.enrol_with_hid(lug, key)
            path = lug.path
        factor = Fido2Factor(device=windows_device(key), interaction=Fido2Interaction())
        factor._client().get_assertion = unittest.mock.Mock(side_effect=_cancelled())
        with self.assertRaises(KeyslotError) as raised:
            factor.enroll_or_reuse_credential(Luggage.inspect(path)["luggage_id"])
        self.assertNotIsInstance(raised.exception, cryptoluggage.fido2_keyslot.Fido2NoCredentialError)
        self.assertIn("0x800704C7", str(raised.exception))
        self.assertEqual(key.make_credential_count, 1)


def _cancelled():
    from fido2.client import ClientError
    from fake_windows_webauthn import WindowsError_, ERROR_CANCELLED
    return ClientError.ERR.OTHER_ERROR(WindowsError_(ERROR_CANCELLED, "The operation was canceled by the user."))


class TestWhenWindowsRouteIsUsed(WindowsFido2Case):
    def source_of_devices(self, windows, hid, available):
        """The devices Fido2Factor finds by itself (no injected source), with the HID list and Windows replaced."""
        key = FakeCtap2Device(pin=None)
        factor = Fido2Factor(interaction=Fido2Interaction())
        with unittest.mock.patch.object(hostos, "is_windows", return_value=windows), \
                unittest.mock.patch("fido2.hid.CtapHidDevice.list_devices", return_value=[key] if hid else []), \
                unittest.mock.patch.object(fido2_windows, "available", return_value=available), \
                unittest.mock.patch.object(fido2_windows, "_real_client",
                                           side_effect=lambda collector: windows_device(key)._client_factory(collector)):
            try:
                return factor.device(), key, factor
            except KeyslotError as ex:
                return ex, key, factor

    def test_linux_without_a_key_is_the_same_error_as_ever(self):
        found, _, _ = self.source_of_devices(windows=False, hid=False, available=True)
        self.assertIsInstance(found, KeyslotError)
        self.assertIn("No FIDO2 security key found", str(found))

    def test_hid_is_preferred_where_it_works(self):
        found, key, factor = self.source_of_devices(windows=True, hid=True, available=True)
        self.assertIs(found, key)
        self.assertFalse(factor.os_managed)

    def test_windows_without_hid_access_uses_the_os_route(self):
        found, _, factor = self.source_of_devices(windows=True, hid=False, available=True)
        self.assertIsInstance(found, fido2_windows.WindowsWebAuthnDevice)
        self.assertTrue(factor.os_managed)

    def test_windows_without_the_api_has_no_key(self):
        found, _, _ = self.source_of_devices(windows=True, hid=False, available=False)
        self.assertIsInstance(found, KeyslotError)

    def test_the_real_client_is_python_fidos_with_the_raw_salt_option(self):
        made = []

        class WindowsClient:
            def __init__(self, collector, handle=None, allow_hmac_secret=False):
                made.append((collector, allow_hmac_secret))

        windows_module = types.ModuleType("fido2.client.windows")
        windows_module.WindowsClient = WindowsClient
        api = types.ModuleType("fido2.client.win_api")
        api.WEBAUTHN_API_VERSION = 9
        with unittest.mock.patch.dict(sys.modules, {"fido2.client.windows": windows_module, "fido2.client.win_api": api}), \
                unittest.mock.patch("fido2.client.win_api", api, create=True):
            device = fido2_windows.WindowsWebAuthnDevice()
            device.make_client("collector")
            self.assertEqual(made, [("collector", True)])
            with unittest.mock.patch.object(hostos, "is_windows", return_value=True):
                self.assertTrue(fido2_windows.available())
            api.WEBAUTHN_API_VERSION = 3
            with self.assertRaises(fido2_windows.WindowsWebAuthnUnavailable):
                device.make_client("collector")
            with unittest.mock.patch.object(hostos, "is_windows", return_value=True):
                self.assertFalse(fido2_windows.available())
            factor = Fido2Factor(device=device, interaction=Fido2Interaction())
            with self.assertRaises(KeyslotError) as raised:
                factor.info()
            self.assertIn("version 3", str(raised.exception))

    def test_an_api_that_drops_the_salts_gives_a_clean_refusal_not_a_wrong_key(self):
        key = FakeCtap2Device(pin=None)
        lug = self.luggage()
        with lug:
            self.enrol_with_hid(lug, key)
            path = lug.path
        with self.assertRaises(cryptoluggage.BadPasswordOrCorruptedException):
            self.open_with(path, windows_device(key, api_version=3))          # nothing opens it: no passphrase was given
        factor = Fido2Factor(device=windows_device(key, api_version=3), interaction=Fido2Interaction())
        with self.assertRaises(KeyslotError) as direct:
            factor.enroll_or_reuse_credential(Luggage.inspect(path)["luggage_id"])
        self.assertIn("no hmac-secret output", str(direct.exception))


class TestTheCommandLineOnWindows(WindowsFido2Case):
    def run_try(self, force, key):
        path = self.path_with_slot(key)
        before = key.get_assertion_count                    # the enrolment's own
        output = io.StringIO()
        with contextlib.redirect_stdout(output), \
                unittest.mock.patch.object(hostos, "is_windows", return_value=True), \
                unittest.mock.patch("fido2.hid.CtapHidDevice.list_devices", return_value=[]), \
                unittest.mock.patch.object(fido2_windows, "available", return_value=True), \
                unittest.mock.patch.object(fido2_windows, "_real_client",
                                           side_effect=lambda collector: windows_device(key)._client_factory(collector)):
            opened = cli._try_fido2_open(path, legacy=False, no_fido2=False, force_fido2=force)
        self.asked_the_key = key.get_assertion_count - before
        return opened, output.getvalue()

    def path_with_slot(self, key):
        lug = self.luggage()
        with lug:
            self.enrol_with_hid(lug, key)
            return lug.path

    def test_the_automatic_attempt_does_not_pop_windows_up(self):
        key = FakeCtap2Device(pin=None)
        opened, said = self.run_try(False, key)
        self.assertIsNone(opened)
        self.assertIn("--fido2", said)
        self.assertEqual(self.asked_the_key, 0)

    def test_open_with_fido2_goes_through_windows(self):
        key = FakeCtap2Device(pin=None)
        opened, _ = self.run_try(True, key)
        self.assertIsNotNone(opened)
        opened.close()
        self.assertEqual(self.asked_the_key, 1)

    def test_key_add_through_windows_says_what_it_cannot_check_and_enrols(self):
        key = FakeCtap2Device(pin=None)
        first = self.luggage("first.lug")
        with first:
            self.enrol_with_hid(first, key)
        second = self.luggage("second.lug")
        output = io.StringIO()
        with second, contextlib.redirect_stdout(output):
            enrolled = cli.Main(second).trust_hw_key(confirm=False, fido2_device=windows_device(key))
        self.assertTrue(enrolled)
        self.assertIn("Windows WebAuthn API", output.getvalue())
        self.assertEqual(key.make_credential_count, 1)

    def test_key_add_through_windows_on_a_key_without_the_credential_enrols_nothing(self):
        key = FakeCtap2Device(pin=None)
        lug = self.luggage()
        output = io.StringIO()
        with lug, contextlib.redirect_stdout(output):
            enrolled = cli.Main(lug).trust_hw_key(confirm=False, fido2_device=windows_device(key))
            slots = lug.list_keyslots()
        self.assertFalse(enrolled)
        self.assertEqual(len(slots), 1)
        self.assertEqual(key.make_credential_count, 0)

    def test_the_linux_enrolment_checks_are_unchanged(self):
        key = FakeCtap2Device(pin=None, supports_rk=False)
        lug = self.luggage()
        output = io.StringIO()
        with lug, contextlib.redirect_stdout(output):
            self.assertFalse(cli.Main(lug).trust_hw_key(confirm=False, fido2_device=key))
        self.assertIn("resident", output.getvalue())


class TestPasskeysAreNotUsedThroughWindows(WindowsFido2Case):
    def test_refused_clearly(self):
        from cryptoluggage.passkey_keyslot import PasskeyDeviceFactor
        key = FakeCtap2Device(pin=None)
        factor = PasskeyDeviceFactor(device=windows_device(key), interaction=Fido2Interaction())
        with self.assertRaises(KeyslotError) as raised:
            factor._client()
        self.assertIn("Windows WebAuthn API", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
