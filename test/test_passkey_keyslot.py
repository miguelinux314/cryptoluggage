#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The passkey keyslot (cryptoluggage/passkey_keyslot.py): a WebAuthn credential used through the browser.

No browser and no hardware exist here. The browser side is modelled at the payload level by test/fake_webauthn.py;
the CLI path (a credential on a roaming security key) runs against test/fake_fido2.py's software CTAP2.1 authenticator.
Real-browser and real-key behaviour is NOT verified by this file.
"""
try:
    import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
except ImportError:      # the helper is not in every checkout
    pass
import base64
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from cryptoluggage import Luggage
from cryptoluggage.luggage import BadPasswordOrCorruptedException, KeyslotError, PassphraseFactor
from cryptoluggage.passkey_keyslot import (
    PasskeyFactor, PasskeyDeviceFactor, parse_container, prf_salt, derive_kek, public_passkeys_of, b64decode,
    PASSKEY_RP_ID, PRF_OUTPUT_BYTES, SALT_BYTES)
from fake_fido2 import FakeCtap2Device
from fake_webauthn import FakeBrowserPasskeys, b64

PASS = "correct horse battery staple 1"


def _fast_create_new(path, passphrase, **kwargs):
    return Luggage._create_new_for_tests(path=path, passphrase=passphrase, kdf="pbkdf2", allow_pbkdf2=True)


def factor_from(payload: dict) -> PasskeyFactor:
    return PasskeyFactor(base64.b64decode(payload["credential_id"]), base64.b64decode(payload["prf"]),
                         salt=base64.b64decode(payload["salt"]), uv=payload["uv"], attachment=payload["attachment"])


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-passkey-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "p.lug")
        env = unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TPM": "1"})
        env.start()
        self.addCleanup(env.stop)
        self.lug = _fast_create_new(self.path, bytearray(PASS.encode()))
        self.addCleanup(self._close)

    def _close(self):
        try:
            self.lug.close()
        except Exception:
            pass

    def enrol(self, authenticator=None):
        authenticator = authenticator or FakeBrowserPasskeys()
        payload = authenticator.enrol_payload()
        factor = factor_from(payload)
        slot_id = self.lug.enroll_keyslot(factor)
        factor.clear()
        return authenticator, payload, slot_id

    def reopen_with_passkey(self, authenticator):
        self.lug.close()
        payload = authenticator.unlock_payload(Luggage.public_passkeys(self.path))
        factor = PasskeyFactor(base64.b64decode(payload["credential_id"]), base64.b64decode(payload["prf"]))
        return Luggage(self.path, passphrase=None, try_fido2=False, try_tpm=False, extra_factors=[factor])


class TestFactor(Base):
    def test_enrol_then_open_with_the_passkey_alone(self):
        authenticator, payload, slot_id = self.enrol()
        self.lug = self.reopen_with_passkey(authenticator)
        self.assertEqual(self.lug._unlocked_slot_type, "passkey")
        self.assertEqual(self.lug._unlocked_slot_id, slot_id)
        slots = {s["slot_id"]: s for s in self.lug.list_keyslots()}
        self.assertEqual(slots[slot_id]["type"], "passkey")
        self.assertEqual(slots[slot_id]["rp_id"], PASSKEY_RP_ID)
        self.assertEqual(slots[slot_id]["uv"], "discouraged")
        self.assertEqual(slots[slot_id]["prf"], "webauthn-prf-v1")
        self.assertEqual(slots[slot_id]["credential_id"], payload["credential_id"])
        self.assertTrue(slots[slot_id]["device_id"].startswith("passkey:"))
        self.assertEqual(slots[slot_id]["params"], {})

    def test_uv_state_is_recorded_and_changes_the_secret(self):
        authenticator = FakeBrowserPasskeys(uv=True)
        _, payload, slot_id = self.enrol(authenticator)
        self.assertTrue(payload["uv"])
        self.assertEqual([s for s in self.lug.list_keyslots() if s["slot_id"] == slot_id][0]["uv"], "required")
        self.assertEqual(Luggage.public_passkeys(self.path)[0]["uv"], True)
        # The same credential without UV gives another secret: it must not open the slot.
        authenticator.uv = False
        self.lug.close()
        payload = authenticator.unlock_payload(Luggage.public_passkeys(self.path))
        factor = PasskeyFactor(base64.b64decode(payload["credential_id"]), base64.b64decode(payload["prf"]))
        with self.assertRaises(BadPasswordOrCorruptedException):
            self.lug = Luggage(self.path, passphrase=None, try_fido2=False, try_tpm=False, extra_factors=[factor])
        self.lug = Luggage(self.path, passphrase=bytearray(PASS.encode()), try_fido2=False, try_tpm=False)

    def test_wrong_secret_and_other_credential_open_nothing(self):
        authenticator, payload, _ = self.enrol()
        self.lug.close()
        for prf in (os.urandom(32), base64.b64decode(payload["prf"])[::-1]):
            factor = PasskeyFactor(base64.b64decode(payload["credential_id"]), prf)
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(self.path, passphrase=None, try_fido2=False, try_tpm=False, extra_factors=[factor])
        other = FakeBrowserPasskeys()
        credential_id, _ = other.create()
        factor = PasskeyFactor(credential_id, os.urandom(32))
        with self.assertRaises(BadPasswordOrCorruptedException):
            Luggage(self.path, passphrase=None, try_fido2=False, try_tpm=False, extra_factors=[factor])

    def test_wrong_length_secrets_are_refused(self):
        credential_id = os.urandom(32)
        for size in (0, 16, 31, 33, 64):
            with self.assertRaises(KeyslotError):
                PasskeyFactor(credential_id, os.urandom(size), salt=os.urandom(32))
        with self.assertRaises(KeyslotError):
            derive_kek(os.urandom(31), os.urandom(32), "id", "slot", credential_id)
        for size in (0, 8, 15, 1024):
            with self.assertRaises(KeyslotError):
                PasskeyFactor(os.urandom(size), os.urandom(32))
        with self.assertRaises(KeyslotError):
            PasskeyFactor(credential_id, os.urandom(32), salt=os.urandom(31))
        with self.assertRaises(KeyslotError):       # a factor that was never given its salt cannot enrol
            self.lug.enroll_keyslot(PasskeyFactor(credential_id, os.urandom(32)))

    def test_tampering_with_the_public_container_breaks_the_unlock(self):
        authenticator, payload, slot_id = self.enrol()
        self.lug.close()
        conn = sqlite3.connect(self.path)
        try:
            slots = Luggage._public_keyslots_raw_from(conn)
        finally:
            conn.close()
        slot = [s for s in json.loads(slots) if parse_container(base64.b64decode(s["wrapped_key"]))][0]
        container = json.loads(base64.b64decode(slot["wrapped_key"]))
        for field, value in (("salt", b64(os.urandom(32))), ("cred", b64(os.urandom(32)))):
            changed = dict(container, **{field: value})
            wrapped = json.dumps(changed).encode()
            factor_payload = authenticator.unlock_payload(Luggage.public_passkeys(self.path))
            factor = PasskeyFactor(base64.b64decode(factor_payload["credential_id"]),
                                   base64.b64decode(factor_payload["prf"]))
            self.assertIsNone(factor.unwrap(wrapped, self.lug.params.luggage_id, slot["slot_id"], {}))
        # A flipped bit of the token too
        token = bytearray(base64.b64decode(container["ct"]))
        token[-1] ^= 1
        wrapped = json.dumps(dict(container, ct=b64(token))).encode()
        factor = PasskeyFactor(base64.b64decode(payload["credential_id"]), base64.b64decode(payload["prf"]))
        self.assertIsNone(factor.unwrap(wrapped, self.lug.params.luggage_id, slot["slot_id"], {}))

    def test_kek_is_bound_to_luggage_slot_credential_and_salt(self):
        prf, salt, cred = os.urandom(32), os.urandom(32), os.urandom(32)
        base = derive_kek(prf, salt, "L", "S", cred)
        self.assertEqual(len(base), 32)
        for variant in (derive_kek(prf, salt, "M", "S", cred), derive_kek(prf, salt, "L", "T", cred),
                        derive_kek(prf, salt, "L", "S", os.urandom(32)), derive_kek(prf, os.urandom(32), "L", "S", cred),
                        derive_kek(os.urandom(32), salt, "L", "S", cred)):
            self.assertNotEqual(variant, base)
        self.assertNotIn(prf, base)

    def test_prf_input_hashing_matches_webauthn(self):
        salt = bytes(range(32))
        self.assertEqual(prf_salt(salt), hashlib.sha256(b"WebAuthn PRF\x00" + salt).digest())

    def test_container_parsing_rejects_garbage(self):
        good = json.dumps({"t": "passkey", "v": 1, "cred": b64(os.urandom(32)), "salt": b64(os.urandom(32)),
                           "uv": False, "ct": b64(os.urandom(70))}).encode()
        self.assertIsNotNone(parse_container(good))
        bad = [b"", b"nope", b"[]", b"{}", good + b" " * 9000,
               json.dumps({"t": "passkey", "v": 2}).encode(),
               json.dumps({"t": "tpm2-sealed", "v": 1}).encode(),
               json.dumps({"t": "passkey", "v": 1, "cred": "!!", "salt": b64(os.urandom(32)), "ct": b64(b"x")}).encode(),
               json.dumps({"t": "passkey", "v": 1, "cred": b64(os.urandom(32)), "salt": b64(os.urandom(31)),
                           "ct": b64(b"x")}).encode(),
               json.dumps({"t": "passkey", "v": 1, "cred": b64(os.urandom(4)), "salt": b64(os.urandom(32)),
                           "ct": b64(b"x")}).encode(),
               json.dumps({"t": "passkey", "v": 1, "cred": b64(os.urandom(32)), "salt": b64(os.urandom(32)),
                           "uv": "yes", "ct": b64(b"x")}).encode()]
        for blob in bad:
            self.assertIsNone(parse_container(blob), blob[:60])

    def test_strict_base64(self):
        self.assertEqual(b64decode("AAAA", "x", 3, 3), b"\0\0\0")
        for text in (None, 5, "AA AA", "AAA*", "A" * 100000, ""):
            with self.assertRaises(KeyslotError):
                b64decode(text, "x", 3, 3)


class TestInterplay(Base):
    def test_public_structure_counts_and_hints(self):
        self.enrol()
        self.assertEqual(Luggage.public_keyslot_counts(self.path), {"passphrase": 1, "passkey": 1})
        kinds = [s["kind"] for s in Luggage.public_keyslots(self.path)]
        self.assertEqual(sorted(kinds), ["passkey", "passphrase"])
        self.assertEqual(Luggage.public_fido2_uv_hints(self.path), set())
        self.assertFalse(Luggage.fido2_keyslots_present(self.path))
        self.assertEqual(len(Luggage.public_passkeys(self.path)), 1)

    def test_passphrase_and_other_factors_skip_the_passkey_slot(self):
        self.enrol()
        slots = self.lug._v2_read_keyslots()
        slot = [s for s in slots if parse_container(base64.b64decode(s["wrapped_key"]))][0]
        factor = PassphraseFactor(bytearray(PASS.encode()))
        with self.assertRaises(KeyslotError):        # "not a passphrase slot's parameters": skipped by the trial loop
            Luggage._unwrap_master_key(slot, factor, self.lug.params.luggage_id)
        self.lug.close()
        # The passphrase still opens it, and the passkey slot is simply ignored.
        self.lug = Luggage(self.path, passphrase=bytearray(PASS.encode()), try_fido2=False, try_tpm=False)
        self.assertEqual(self.lug._unlocked_slot_type, "passphrase")

    def test_tpm_factor_does_not_misreport_a_passkey_slot_as_malformed(self):
        from cryptoluggage.tpm_keyslot import Tpm2Factor
        self.enrol()
        slot = [s for s in self.lug._v2_read_keyslots() if parse_container(base64.b64decode(s["wrapped_key"]))][0]
        factor = Tpm2Factor(backend=unittest.mock.Mock())
        self.assertIsNone(factor.unwrap(base64.b64decode(slot["wrapped_key"]), self.lug.params.luggage_id,
                                        slot["slot_id"], {}))
        self.assertNotEqual(getattr(factor, "failure_reason", None), "the TPM keyslot is malformed")

    def test_last_slot_cannot_be_revoked_and_a_passkey_can(self):
        authenticator, payload, slot_id = self.enrol()
        self.lug.revoke_keyslot(slot_id)
        self.assertEqual(Luggage.public_passkeys(self.path), [])
        authenticator, payload, slot_id = self.enrol()
        self.lug.close()
        self.lug = self.reopen_with_passkey(authenticator)
        passphrase_slot = [s for s in self.lug.list_keyslots() if s["type"] == "passphrase"][0]["slot_id"]
        self.lug.revoke_keyslot(passphrase_slot)
        with self.assertRaises(KeyslotError):
            self.lug.revoke_keyslot(slot_id)

    def test_two_passkeys_open_independently_and_wrong_one_does_not(self):
        first, _, first_id = self.enrol()
        second, _, second_id = self.enrol()
        self.assertEqual(len(Luggage.public_passkeys(self.path)), 2)
        self.lug.close()
        for authenticator, slot_id in ((first, first_id), (second, second_id)):
            self.lug = self.reopen_with_passkey(authenticator)
            self.assertEqual(self.lug._unlocked_slot_id, slot_id)
        self.assertIsNone(FakeBrowserPasskeys().unlock_payload(Luggage.public_passkeys(self.path)))

    def test_rollback_record_and_content_survive_a_passkey_open(self):
        authenticator, _, _ = self.enrol()
        self.lug.secrets["a"] = "value"
        self.lug = self.reopen_with_passkey(authenticator)
        self.assertEqual(self.lug.secrets["a"], "value")
        self.lug.close()
        self.lug = self.reopen_with_passkey(authenticator)       # a second open: the rollback detector accepts it

    def test_rekeying_the_passphrase_leaves_the_passkey_alone(self):
        authenticator, _, slot_id = self.enrol()
        self.lug.change_passphrase(bytearray(b"another long passphrase 22"))
        self.lug.close()
        self.lug = self.reopen_with_passkey(authenticator)
        self.assertEqual(self.lug._unlocked_slot_id, slot_id)


# --- the CLI path: a credential kept on a roaming security key -------------------------------------------------

class TestRoamingKeyFromTheCli(Base):
    """The WebAuthn PRF output equals the CTAP hmac-secret output over salt = SHA-256("WebAuthn PRF\\0" || input), for the
    credential whose rpId is localhost, so a passkey created by the BROWSER on a roaming security key opens from the CLI."""

    def browser_create_on(self, device):
        """What Chrome/Firefox do with a security key: makeCredential (rpId localhost, hmac-secret on), then getAssertion with
        the PRF input. Done here with python-fido2's own client (an independent code path from PasskeyDeviceFactor's)."""
        from fido2.client import Fido2Client, DefaultClientDataCollector
        from fido2.ctap2.extensions import HmacSecretExtension
        origin = "http://localhost:10099"
        client = Fido2Client(device, DefaultClientDataCollector(origin, verify=lambda rp, o: rp == "localhost"),
                             extensions=[HmacSecretExtension()])
        created = client.make_credential({
            "rp": {"id": "localhost", "name": "Cryptoluggage"}, "user": {"id": os.urandom(16), "name": "u"},
            "challenge": os.urandom(32), "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {"residentKey": "discouraged", "userVerification": "discouraged"},
            "extensions": {"prf": {}}})
        self.assertTrue(created.client_extension_results.prf.enabled)
        return client, bytes(created.raw_id)

    def browser_prf(self, client, credential_id, salt):
        selection = client.get_assertion({
            "rpId": "localhost", "challenge": os.urandom(32), "userVerification": "discouraged",
            "allowCredentials": [{"type": "public-key", "id": credential_id}],
            "extensions": {"prf": {"eval": {"first": salt}}}})
        return bytes(selection.get_response(0).client_extension_results.prf.results.first)

    def test_prf_equals_hmac_secret_over_the_hashed_input(self):
        """The core claim, checked against the raw CTAP hmac-secret extension (no `prf` in the way)."""
        from fido2.client import Fido2Client, DefaultClientDataCollector
        from fido2.ctap2.extensions import HmacSecretExtension
        device = FakeCtap2Device()
        client, credential_id = self.browser_create_on(device)
        salt = os.urandom(32)
        via_prf = self.browser_prf(client, credential_id, salt)
        raw = Fido2Client(device, DefaultClientDataCollector("http://localhost", verify=lambda rp, o: rp == "localhost"),
                          extensions=[HmacSecretExtension(allow_hmac_secret=True)])
        selection = raw.get_assertion({
            "rpId": "localhost", "challenge": os.urandom(32), "userVerification": "discouraged",
            "allowCredentials": [{"type": "public-key", "id": credential_id}],
            "extensions": {"hmacGetSecret": {"salt1": prf_salt(salt)}}})
        via_hmac = bytes(selection.get_response(0).client_extension_results.hmacGetSecret.output1)
        self.assertEqual(via_prf, via_hmac)
        # ... and it is the real HMAC of the credential's own secret over that salt
        credential = device.credentials[credential_id]
        self.assertEqual(via_hmac, hmac.new(credential.cred_random_no_uv, prf_salt(salt), hashlib.sha256).digest())

    def test_browser_enrolled_passkey_on_a_security_key_opens_from_the_cli_path(self):
        device = FakeCtap2Device()
        client, credential_id = self.browser_create_on(device)
        salt = os.urandom(32)
        prf = self.browser_prf(client, credential_id, salt)
        factor = PasskeyFactor(credential_id, prf, salt=salt, uv=False, attachment="cross-platform")
        slot_id = self.lug.enroll_keyslot(factor)
        self.lug.close()
        # Unlock through the generic Luggage open with a security key (the CLI path), no passphrase.
        from cryptoluggage.__main__ import CliFido2Interaction
        self.lug = Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False,
                           fido2_interaction=CliFido2Interaction(), fido2_device=device)
        self.assertEqual(self.lug._unlocked_slot_id, slot_id)
        self.assertEqual(self.lug._unlocked_slot_type, "passkey")

    def test_cli_enrolled_passkey_opens_in_the_browser_model(self):
        """The other direction: enrol from the CLI, then take the PRF as a browser would, from the public salt."""
        from cryptoluggage.__main__ import CliFido2Interaction
        device = FakeCtap2Device()
        device_factor = PasskeyDeviceFactor(interaction=CliFido2Interaction(), device=device)
        factor = device_factor.enrol_credential()
        slot_id = self.lug.enroll_keyslot(factor)
        public = Luggage.public_passkeys(self.path)[0]
        client = None
        from fido2.client import Fido2Client, DefaultClientDataCollector
        from fido2.ctap2.extensions import HmacSecretExtension
        client = Fido2Client(device, DefaultClientDataCollector("http://localhost:1", verify=lambda rp, o: True),
                             extensions=[HmacSecretExtension()])
        prf = self.browser_prf(client, base64.b64decode(public["credential_id"]), base64.b64decode(public["salt"]))
        self.lug.close()
        browser_factor = PasskeyFactor(base64.b64decode(public["credential_id"]), prf)
        self.lug = Luggage(self.path, passphrase=None, try_fido2=False, try_tpm=False, extra_factors=[browser_factor])
        self.assertEqual(self.lug._unlocked_slot_id, slot_id)

    def test_a_platform_or_synced_passkey_is_refused_politely_by_the_cli_path(self):
        from cryptoluggage.__main__ import CliFido2Interaction
        authenticator, _, _ = self.enrol(FakeBrowserPasskeys(attachment="platform"))
        self.lug.close()
        device = FakeCtap2Device()          # a plugged-in key that does not hold that credential
        with self.assertRaises(BadPasswordOrCorruptedException):
            Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False,
                    fido2_interaction=CliFido2Interaction(), fido2_device=device)
        self.assertEqual(device.touch_count, 0)             # nothing was asked of the user
        with self.assertRaises(BadPasswordOrCorruptedException):    # no key at all: also an ordinary failure, no crash
            Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False,
                    fido2_interaction=CliFido2Interaction(), fido2_device_source=lambda: [])

    def test_several_keys_connected_never_ask_the_wrong_key_for_a_passkey(self):
        """With several keys connected the CLI hands a LIST of devices over (the FIDO2 touch race). A passkey slot is
        not raced: taking the first key silently would miss the one that holds the passkey and, worse, offer a PIN to
        the wrong key. Refusing with a clear message is the safe answer; with one key everything works as before."""
        from cryptoluggage.__main__ import CliFido2Interaction
        holder, other = FakeCtap2Device(product_name="holder"), FakeCtap2Device(product_name="other", pin="1234")
        factor = PasskeyDeviceFactor(interaction=CliFido2Interaction(), device=holder).enrol_credential()
        self.lug.enroll_keyslot(factor)
        factor.clear()
        self.lug.close()

        class NoPin(CliFido2Interaction):
            def request_pin(self, permissions, rp_id):
                raise AssertionError("a PIN was asked for")

        for devices in ([other, holder], [holder, other]):
            asked = (other.get_assertion_count, holder.get_assertion_count)
            with self.assertRaises(BadPasswordOrCorruptedException) as raised:
                Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False, fido2_interaction=NoPin(),
                        fido2_device=devices)
            self.assertIn("connected at once", str(raised.exception))
            self.assertEqual((other.get_assertion_count, holder.get_assertion_count), asked)    # nobody was asked
        self.lug = Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False,
                           fido2_interaction=CliFido2Interaction(), fido2_device=holder)
        self.assertEqual(self.lug._unlocked_slot_type, "passkey")

    def _flip_public_uv_hint(self, value):
        """Rewrite the (unauthenticated) `uv` member of every passkey container in the file, as an attacker with the
        file could."""
        conn = sqlite3.connect(self.path)
        try:
            slots = json.loads(Luggage._public_keyslots_raw_from(conn))
        finally:
            conn.close()
        for slot in slots:
            container = parse_container(base64.b64decode(slot["wrapped_key"]))
            if container is None:
                continue
            raw = json.loads(base64.b64decode(slot["wrapped_key"]))
            raw["uv"] = value
            slot["wrapped_key"] = b64(json.dumps(raw, separators=(",", ":")).encode())
        lug = Luggage(self.path, passphrase=bytearray(PASS.encode()), try_fido2=False, try_tpm=False)
        try:
            cursor = lug.db_conn.cursor()
            lug._v2_write_keyslots(slots, cursor)
            lug.db_conn.commit()
        finally:
            lug.close()

    def test_a_flipped_public_uv_hint_cannot_downgrade_a_pin_protected_passkey(self):
        """CTAP 2.0-era keys keep one hmac-secret CredRandom for both UV states, so a touch-only assertion gives the
        same PRF output as one after the PIN. The public `uv` hint is not authenticated: with it flipped to false, the
        CLI path asks for a touch only, the slot unwraps, and the Luggage would open without the PIN the slot was
        enrolled with. The encrypted label knows the enrolment-time state: the open must be refused."""
        from cryptoluggage.__main__ import CliFido2Interaction
        device = FakeCtap2Device(single_cred_random=True)
        client, credential_id = self.browser_create_on(device)
        salt = os.urandom(32)
        prf = self.browser_prf(client, credential_id, salt)                  # the same bytes with or without UV here
        # ... enrolled by the page after a PIN-verified assertion (the page saw the UV flag and recorded it)
        factor = PasskeyFactor(credential_id, prf, salt=salt, uv=True, attachment="cross-platform")
        slot_id = self.lug.enroll_keyslot(factor)
        label = [s for s in self.lug.list_keyslots() if s["slot_id"] == slot_id][0]
        self.assertEqual(label["uv"], "required")
        self.lug.close()
        self.assertEqual(Luggage.public_passkeys(self.path)[0]["uv"], True)
        self._flip_public_uv_hint(False)
        self.assertEqual(Luggage.public_passkeys(self.path)[0]["uv"], False)

        class NoPin(CliFido2Interaction):
            def request_pin(self, permissions, rp_id):
                raise AssertionError("a PIN was asked for")

        with self.assertRaises(BadPasswordOrCorruptedException) as raised:
            Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False, fido2_interaction=NoPin(),
                    fido2_device=device)
        self.assertIn("user verification", str(raised.exception))
        self.assertIn("'required'", str(raised.exception))
        # The hint restored, a key that cannot verify the user (no PIN) still cannot open it touch-only...
        self._flip_public_uv_hint(True)
        with self.assertRaises(BadPasswordOrCorruptedException):
            Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False, fido2_interaction=NoPin(),
                    fido2_device=device)
        # ... and the passphrase slot is untouched by all this.
        self.lug = Luggage(self.path, passphrase=bytearray(PASS.encode()), try_fido2=False, try_tpm=False)
        self.assertEqual(self.lug._unlocked_slot_type, "passphrase")

    def _enrol_with_pin(self, device, **kwargs):
        from cryptoluggage.__main__ import CliFido2Interaction
        interaction = CliFido2Interaction()
        interaction._pin = "1234"
        return PasskeyDeviceFactor(interaction=interaction, device=device).enrol_credential(**kwargs)

    def test_pin_passkey_enrols_on_a_key_that_keeps_pin_and_touch_secrets_apart(self):
        factor = self._enrol_with_pin(FakeCtap2Device(pin="1234"))
        self.assertTrue(factor.uv)

    def test_pin_passkey_refused_on_a_key_with_one_secret_for_both_states(self):
        device = FakeCtap2Device(pin="1234", single_cred_random=True)
        with self.assertRaises(KeyslotError) as raised:
            self._enrol_with_pin(device)
        self.assertIn("same secret with and without its PIN", str(raised.exception))
        self.assertIn("--touch-only", str(raised.exception))

    def test_touch_only_enrols_without_the_pin_on_such_a_key(self):
        from cryptoluggage.__main__ import Main
        device = FakeCtap2Device(product_name="Old", pin="1234", single_cred_random=True)
        main = Main(luggage=self.lug)
        with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt", return_value="TRUST"):
            from cryptoluggage.__main__ import CliFido2Interaction
            interaction = CliFido2Interaction()
            interaction._pin = "1234"                        # creating a credential on a key with a PIN needs it
            ok, printed = TestCliPorcelain._capture(self, main.add_passkey, fido2_device=device, touch_only=True,
                                                    interaction=interaction)
        self.assertTrue(ok, printed)
        label = [s for s in self.lug.list_keyslots() if s["type"] == "passkey"][0]
        self.assertEqual(label["uv"], "discouraged")

    def test_pin_passkey_on_an_always_uv_key_is_not_wrongly_refused(self):
        factor = self._enrol_with_pin(FakeCtap2Device(pin="1234", always_uv=True, single_cred_random=True))
        self.assertTrue(factor.uv)

    def test_pin_protected_key_enrols_and_opens_a_passkey_slot_from_the_cli(self):
        """A security key with a PIN: `key add --passkey` enrols with user verification (like a browser's "preferred"),
        the label records it, and opening asks for the PIN once (python-fido2 pre-flights the allow list with the same
        PIN token: the software authenticator must accept that, as real keys do)."""
        from cryptoluggage.__main__ import CliFido2Interaction

        class Pin(CliFido2Interaction):
            def __init__(self):
                super().__init__()
                self.asked = 0

            def request_pin(self, permissions, rp_id):
                self.asked += 1
                return "1234"

        device = FakeCtap2Device(pin="1234")
        enrol = Pin()
        factor = PasskeyDeviceFactor(interaction=enrol, device=device).enrol_credential()
        self.assertTrue(factor.uv)
        slot_id = self.lug.enroll_keyslot(factor)
        factor.clear()
        self.assertEqual([s for s in self.lug.list_keyslots() if s["slot_id"] == slot_id][0]["uv"], "required")
        self.assertEqual(Luggage.public_passkeys(self.path)[0]["uv"], True)
        self.lug.close()
        opening = Pin()
        self.lug = Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False, fido2_interaction=opening,
                           fido2_device=device)
        self.assertEqual(self.lug._unlocked_slot_id, slot_id)
        self.assertEqual(device.pin_retries, 8)                     # no wrong guess was recorded

    def test_key_without_prf_support_cannot_enrol_from_the_cli(self):
        from cryptoluggage.__main__ import CliFido2Interaction
        device = FakeCtap2Device()
        original = device._handle_get_info

        def no_hmac():
            return original()
        device_factor = PasskeyDeviceFactor(interaction=CliFido2Interaction(), device=device)
        device_factor.info().extensions.remove("hmac-secret")
        with self.assertRaises(KeyslotError) as raised:
            device_factor.enrol_credential()
        self.assertIn("hmac-secret", str(raised.exception))
        self.assertEqual(device.make_credential_count, 0)


class TestCliPorcelain(Base):
    def _capture(self, func, *args, **kwargs):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = func(*args, **kwargs)
        return result, out.getvalue()

    def test_key_add_passkey_enrols_lists_and_opens(self):
        from cryptoluggage.__main__ import Main
        device = FakeCtap2Device(product_name="Roaming Key")
        main = Main(luggage=self.lug)
        with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt", return_value="TRUST"):
            ok, printed = self._capture(main.add_passkey, fido2_device=device)
        self.assertTrue(ok, printed)
        self.assertIn("Enrolled keyslot", printed)
        self.assertEqual(device.make_credential_count, 1)
        self.assertGreaterEqual(device.get_assertion_count, 2)     # the secret and the check (python-fido2 may probe too)
        _, listing = self._capture(main.list_keyslots)
        self.assertIn("passkey", listing)
        self.assertIn("security key", listing)
        self.assertEqual(Luggage.public_keyslot_counts(self.path), {"passphrase": 1, "passkey": 1})
        self.lug.close()
        from cryptoluggage.__main__ import CliFido2Interaction
        self.lug = Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False,
                           fido2_interaction=CliFido2Interaction(), fido2_device=device)
        self.assertEqual(self.lug._unlocked_slot_type, "passkey")
        self.assertEqual(device.make_credential_count, 1)

    def test_key_add_passkey_declined_or_unsupported_enrols_nothing(self):
        from cryptoluggage.__main__ import Main
        main = Main(luggage=self.lug)
        device = FakeCtap2Device()
        with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt", return_value="no"):
            ok, printed = self._capture(main.add_passkey, fido2_device=device)
        self.assertFalse(ok)
        self.assertEqual(device.make_credential_count, 0)
        no_hmac = FakeCtap2Device()
        original_info = no_hmac._handle_get_info

        def without_hmac():
            from fido2 import cbor
            data = original_info()
            decoded = cbor.decode(data[1:])
            decoded[2] = []
            return bytes([0]) + cbor.encode(decoded)
        no_hmac._handle_get_info = without_hmac
        with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt", return_value="TRUST"):
            ok, printed = self._capture(main.add_passkey, fido2_device=no_hmac)
        self.assertFalse(ok)
        self.assertIn("hmac-secret", printed)
        self.assertEqual(no_hmac.make_credential_count, 0)
        self.assertEqual(Luggage.public_keyslot_counts(self.path), {"passphrase": 1})

    def test_no_key_plugged_in_is_a_polite_message(self):
        from cryptoluggage.__main__ import Main
        main = Main(luggage=self.lug)
        with unittest.mock.patch("cryptoluggage.fido2_keyslot.Fido2Factor._resolve_device",
                                 side_effect=KeyslotError("No FIDO2 security key found.")):
            ok, printed = self._capture(main.add_passkey)
        self.assertFalse(ok)
        self.assertIn("cl gui", printed)

    def test_command_surface_knows_the_flag(self):
        from cryptoluggage import cli_groups
        res = cli_groups.resolve(["key", "add", "x.lug", "passkey"], "cli")
        self.assertEqual(res.args, ["x.lug", "--passkey"])
        res = cli_groups.resolve(["key", "add", "passkey"], "shell")
        self.assertEqual(res.args, ["--passkey"])

    def test_key_list_and_info_show_the_type_for_a_browser_enrolled_slot(self):
        from cryptoluggage.__main__ import Main, _format_keyslot_counts, _keyslot_counts
        self.enrol(FakeBrowserPasskeys(attachment="platform"))
        main = Main(luggage=self.lug)
        _, listing = self._capture(main.list_keyslots)
        self.assertIn("passkey", listing)
        self.assertIn("this device", listing)
        self.assertIn("passkey (browser)", _format_keyslot_counts(_keyslot_counts(self.lug)))

    def test_adding_both_flags_is_refused(self):
        from cryptoluggage.__main__ import Main
        main = Main(luggage=self.lug)
        ok, printed = self._capture(main.add_key, passkey=True, fido2_nopin=True)
        self.assertFalse(ok)
        self.assertIn("at most one", printed)
        ok, printed = self._capture(main.add_key, passkey=True, no_auth=True)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
