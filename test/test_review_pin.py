"""One wrong security-key PIN costs the key exactly one retry (security review 2026-11-28, web F3 / core F2).

A Luggage is opened by trying every factor on every keyslot, and several factors (touch-only FIDO2, FIDO2 + PIN, the
passkey one) reach the same key, so a rejected PIN used to be offered again once per slot and factor. A real key stops
after three wrong PINs in a row and blocks for good after eight. Software authenticator only (it models the retry
counter, not the block after three)."""
import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

import isolated_env  # noqa: F401

from fake_fido2 import FakeCtap2Device
from cryptoluggage import Luggage, BadPasswordOrCorruptedException
from cryptoluggage.__main__ import CliFido2Interaction, _find_fido2_slot
from cryptoluggage.fido2_keyslot import Fido2Factor
from cryptoluggage.passkey_keyslot import PasskeyDeviceFactor, PasskeyFactor

PIN = "1234"
WRONG = "9999"


class TypedPin(CliFido2Interaction):
    """The CLI's own interaction (it remembers the PIN once typed); only the keyboard is replaced."""

    def __init__(self, answer):
        super().__init__()
        self.answer = answer
        self.asked = 0

    def request_pin(self, permissions, rp_id):
        if self._pin is None:
            self.asked += 1
            self._pin = self.answer
        return self._pin

    def prompt_up(self):
        pass


class PinRetryBase(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-review-pin-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        env = mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TPM": "1"})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("CRYPTOLUGGAGE_NO_FIDO2", None)
        self.path = os.path.join(self.dir, "a.lug")
        self.key = FakeCtap2Device(product_name="Key A", pin=PIN)

    def create(self):
        return Luggage._create_new_for_tests(path=self.path, passphrase="a passphrase for this test only",
                                             kdf="pbkdf2", allow_pbkdf2=True)

    def add_fido2(self, luggage, key, uv="required", pin=PIN):
        factor = Fido2Factor(interaction=TypedPin(pin), device=key, uv=uv)
        factor.enroll_or_reuse_credential(luggage.params.luggage_id, require_uv_match=True)
        luggage.enroll_keyslot(factor)

    def add_device_passkey(self, luggage, key, touch_only=False):
        factor = PasskeyDeviceFactor(interaction=TypedPin(PIN), device=key).enrol_credential(touch_only=touch_only)
        luggage.enroll_keyslot(factor)
        factor.clear()

    def add_browser_passkey(self, luggage, uv=True):
        """A passkey that is not on the key (as one a browser or a phone holds)."""
        luggage.enroll_keyslot(PasskeyFactor(os.urandom(32), os.urandom(32), salt=os.urandom(32), uv=uv))

    def open_with(self, interaction, key=None):
        return Luggage(self.path, passphrase=None, try_fido2=True, try_tpm=False, fido2_interaction=interaction,
                       fido2_device=key or self.key)

    def assertOneRetry(self, key=None):
        """One wrong PIN typed once at an open: the open fails and the key lost exactly one retry."""
        key = key or self.key
        before = key.pin_retries
        wrong = TypedPin(WRONG)
        with self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self.open_with(wrong, key)
        self.assertEqual((before - key.pin_retries, wrong.asked), (1, 1), str(caught.exception))
        self.assertIn("PIN_INVALID", str(caught.exception))


class TestOneWrongPinOneRetry(PinRetryBase):

    def test_two_keys_enrolled_with_a_pin(self):
        backup = FakeCtap2Device(product_name="Key B", pin=PIN, aaguid=b"\x02" * 16)
        with self.create() as luggage:
            self.add_fido2(luggage, self.key)
            self.add_fido2(luggage, backup)
        self.assertOneRetry(self.key)
        self.assertOneRetry(backup)

    def test_fido2_pin_slot_plus_passkeys_that_are_not_on_the_key(self):
        for count in (1, 2, 4):
            with self.subTest(passkeys=count):
                self.key = FakeCtap2Device(product_name="Key A", pin=PIN)
                with self.create() as luggage:
                    self.add_fido2(luggage, self.key)
                    for _ in range(count):
                        self.add_browser_passkey(luggage)
                self.assertOneRetry()
                os.remove(self.path)

    def test_several_pin_passkeys_on_the_key(self):
        for count in (1, 2, 3):
            with self.subTest(passkeys=count):
                self.key = FakeCtap2Device(product_name="Key A", pin=PIN)
                with self.create() as luggage:
                    for _ in range(count):
                        self.add_device_passkey(luggage, self.key)
                self.assertOneRetry()
                os.remove(self.path)

    def test_touch_only_slot_of_another_key_then_pin_slot_and_pin_passkey(self):
        """The default factor order (touch only first): the passkey factor must see the PIN factor's rejection."""
        other = FakeCtap2Device(product_name="Other", pin=None, aaguid=b"\x02" * 16)
        with self.create() as luggage:
            self.add_fido2(luggage, other, uv="discouraged")
            self.add_fido2(luggage, self.key)
            self.add_device_passkey(luggage, self.key)
        self.assertEqual(Luggage.public_fido2_uv_hints(self.path), {"discouraged", "required"})
        self.assertOneRetry()

    def test_pin_first_order_with_a_passkey(self):
        with self.create() as luggage:
            self.add_fido2(luggage, self.key)
            self.add_device_passkey(luggage, self.key)
            self.add_device_passkey(luggage, self.key)
        self.assertEqual(Luggage.public_fido2_uv_hints(self.path), {"required"})
        self.assertOneRetry()

    def test_a_new_open_may_ask_again_and_the_right_pin_opens(self):
        with self.create() as luggage:
            self.add_fido2(luggage, self.key)
            self.add_device_passkey(luggage, self.key)
        typed = TypedPin(WRONG)
        with self.assertRaises(BadPasswordOrCorruptedException):
            self.open_with(typed)
        self.assertEqual(self.key.pin_retries, 7)
        typed.answer = PIN                      # the same object, used again for a new open
        self.open_with(typed).close()
        self.assertEqual(self.key.pin_retries, 8)

    def test_identifying_a_slot_offers_a_wrong_pin_once(self):
        """The two FIDO2 factors of `key list --identify` and of the re-authentication guard."""
        with self.create() as luggage:
            self.add_fido2(luggage, self.key)
            self.add_device_passkey(luggage, self.key)
        with Luggage(self.path, "a passphrase for this test only") as luggage:
            wrong = TypedPin(WRONG)
            with mock.patch("cryptoluggage.__main__.Fido2Factor",
                            side_effect=lambda **kw: Fido2Factor(device=self.key, **kw)):
                self.assertIsNone(_find_fido2_slot(luggage, wrong, prefer_pin=True))
            self.assertEqual((self.key.pin_retries, wrong.asked), (7, 1))

    def test_a_cancelled_pin_prompt_is_not_asked_once_per_slot(self):
        backup = FakeCtap2Device(product_name="Key B", pin=PIN, aaguid=b"\x02" * 16)
        with self.create() as luggage:
            self.add_fido2(luggage, self.key)
            self.add_fido2(luggage, backup)

        class Cancels(TypedPin):
            def request_pin(self, permissions, rp_id):
                self.asked += 1
                raise RuntimeError("cancelled")

        interaction = Cancels(None)
        with self.assertRaises(BadPasswordOrCorruptedException):
            self.open_with(interaction)
        self.assertEqual((self.key.pin_retries, interaction.asked), (8, 1))

    def test_touch_only_still_opens_after_a_rejected_pin_elsewhere(self):
        """A shared interaction that saw a rejection does not stop an assertion that offers no PIN."""
        with self.create() as luggage:
            self.add_fido2(luggage, self.key, uv="discouraged")
        interaction = TypedPin(WRONG)
        factor = Fido2Factor(interaction=interaction, device=self.key, uv="discouraged")
        interaction.pin_rejected = True
        with Luggage(self.path, "a passphrase for this test only") as luggage:
            self.assertTrue(luggage._find_all_keyslots_for_factor(factor))      # starts no new operation
        self.assertTrue(interaction.pin_rejected)
        self.assertEqual((self.key.pin_retries, interaction.asked), (8, 0))

    # --- an interaction object used for more than one operation (re-review R4) -----------------------

    def test_a_look_up_is_not_refused_for_a_pin_rejected_earlier(self):
        with self.create() as luggage:
            self.add_fido2(luggage, self.key)
        typed = TypedPin(WRONG)
        with self.assertRaises(BadPasswordOrCorruptedException):
            self.open_with(typed)
        self.assertTrue(typed.pin_rejected)
        typed.answer = PIN
        with Luggage(self.path, "a passphrase for this test only") as luggage:
            factor = Fido2Factor(interaction=typed, device=self.key, uv="required")
            self.assertIsNotNone(luggage.find_keyslot_for_factor(factor))
        self.assertEqual((self.key.pin_retries, typed.pin_rejected), (8, False))

    def test_each_look_up_may_ask_again_and_costs_one_retry(self):
        backup = FakeCtap2Device(product_name="Key B", pin=PIN, aaguid=b"\x02" * 16)
        with self.create() as luggage:
            self.add_fido2(luggage, self.key)
            self.add_fido2(luggage, backup)
        wrong = TypedPin(WRONG)
        with Luggage(self.path, "a passphrase for this test only") as luggage, \
                mock.patch("cryptoluggage.__main__.Fido2Factor",
                           side_effect=lambda **kw: Fido2Factor(device=self.key, **kw)):
            for look_up in (1, 2):
                self.assertIsNone(_find_fido2_slot(luggage, wrong, prefer_pin=True))
                self.assertEqual((8 - self.key.pin_retries, wrong.asked), (look_up, look_up))

    def test_the_two_modes_of_one_look_up_offer_a_wrong_pin_once_to_an_always_uv_key(self):
        """On an alwaysUv key even the touch-only mode offers the PIN, so the second mode must stay refused although it
        is another call of find_keyslot_for_factor."""
        for prefer_pin in (False, True):
            with self.subTest(prefer_pin=prefer_pin):
                self.key = FakeCtap2Device(product_name="Key A", pin=PIN, always_uv=True)
                with self.create() as luggage:
                    self.add_fido2(luggage, self.key)
                wrong = TypedPin(WRONG)
                with Luggage(self.path, "a passphrase for this test only") as luggage, \
                        mock.patch("cryptoluggage.__main__.Fido2Factor",
                                   side_effect=lambda **kw: Fido2Factor(device=self.key, **kw)):
                    self.assertIsNone(_find_fido2_slot(luggage, wrong, prefer_pin=prefer_pin))
                self.assertEqual((self.key.pin_retries, wrong.asked), (7, 1))
                os.remove(self.path)

    def test_an_interaction_that_cannot_take_the_attribute_is_tolerated(self):
        """The interaction is duck-typed; a rejected PIN must stay a rejected PIN, not become an AttributeError."""
        with self.create() as luggage:
            self.add_fido2(luggage, self.key)

        class Sealed:
            __slots__ = ("asked",)

            def __init__(self):
                self.asked = 0

            def prompt_up(self):
                pass

            def request_pin(self, permissions, rp_id):
                self.asked += 1
                return WRONG

            def request_uv(self, permissions, rp_id):
                return True

        interaction = Sealed()
        with self.assertRaises(BadPasswordOrCorruptedException) as caught:
            self.open_with(interaction)
        self.assertIn("PIN_INVALID", str(caught.exception))
        self.assertEqual((self.key.pin_retries, interaction.asked), (7, 1))
        with Luggage(self.path, "a passphrase for this test only") as luggage:
            factor = Fido2Factor(interaction=Sealed(), device=self.key, uv="required")
            self.assertIsNone(luggage.find_keyslot_for_factor(factor))
        self.assertTrue(factor.pin_rejected)


if __name__ == "__main__":
    unittest.main()
