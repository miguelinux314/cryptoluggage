#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl create <path> --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os`: a Luggage whose only keyslot is a hardware one.

Never touches real hardware: the FIDO2 key is test/fake_fido2.py's software authenticator, the
TPM is test/fake_tpm2's fake tpm2-tools behind the direct backend (same seams as
test_fido2_keyslot.py / test_tpmd.py). The Argon2id cost of Luggage.create_new is swapped for
pbkdf2 (orthogonal to what is tested here).
"""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import test_tpmd
from fake_fido2 import FakeCtap2Device

from cryptoluggage import Luggage
from cryptoluggage.fido2_keyslot import Fido2Factor, Fido2Interaction
from cryptoluggage.__main__ import Main, _create_hardware_only_luggage

_REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def _fast_create_new(path, passphrase, **kwargs):
    return Luggage._create_new_for_tests(path=path, passphrase=passphrase, kdf="pbkdf2",
                                         allow_pbkdf2=True)


class _Base(test_tpmd.FakeTpmTestCase):
    def setUp(self):
        super().setUp()
        self._dir = tempfile.mkdtemp(prefix="cl-hwcreate-")
        self.addCleanup(shutil.rmtree, self._dir, True)
        self.path = os.path.join(self._dir, "hw.lug")
        env = unittest.mock.patch.dict(os.environ, {
            "CRYPTOLUGGAGE_RUNTIME_DIR": os.path.join(self._dir, "run")})
        os.makedirs(os.path.join(self._dir, "run"), mode=0o700)
        env.start()
        self.addCleanup(env.stop)
        patch = unittest.mock.patch.object(Luggage, "create_new", side_effect=_fast_create_new)
        patch.start()
        self.addCleanup(patch.stop)

    def _create(self, keyslot, mode=None, no_auth=False, typed=("HARDWARE",),
                device=None):
        """Run the creation with the typed confirmations in order (HARDWARE, then the existing
        flow's own: TRUST for fido, MACHINE / OS for tpm). Returns (luggage or None, output,
        exit code or None)."""
        device = device or FakeCtap2Device(product_name="Fake Key")
        answers = list(typed)
        self.prompts = []

        def answer(text, *a, **k):
            self.prompts.append(text)
            return answers.pop(0)
        out = io.StringIO()
        luggage, code = None, None
        with unittest.mock.patch(
                "cryptoluggage.__main__.Fido2Factor",
                side_effect=lambda interaction=None, timeout_ms=None, **kw: Fido2Factor(
                    device=device, interaction=interaction,
                    allow_low_pin_retries=kw.get("allow_low_pin_retries", False),
                    uv=kw.get("uv", "discouraged"))), \
            unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                side_effect=answer), \
                contextlib.redirect_stdout(out):
            try:
                luggage = _create_hardware_only_luggage(self.path, keyslot, mode, no_auth)
            except SystemExit as ex:
                code = ex.code
        return luggage, out.getvalue(), code

    def _assert_no_files(self):
        for suffix in ("", ".bak", "-journal", "-wal", "-shm"):
            self.assertFalse(os.path.exists(self.path + suffix), msg=self.path + suffix)


class TestFidoOnlyCreate(_Base):
    def test_one_fido_slot_opens_with_the_device_and_no_passphrase(self):
        device = FakeCtap2Device(product_name="Fake Key")
        luggage, out, code = self._create("fido", mode="nopin", device=device)
        self.assertIsNone(code, msg=out)
        luggage.close()
        slots = Luggage.public_keyslot_counts(self.path)
        self.assertEqual(slots, {"fido2": 1})
        reopened = Luggage(path=self.path, passphrase=None, try_fido2=True, try_tpm=False,
                           fido2_interaction=Fido2Interaction(),
                           fido2_device=device)
        try:
            self.assertEqual([s["type"] for s in reopened.list_keyslots()], ["fido2"])
        finally:
            reopened.close()

    def test_no_passphrase_prompt_and_no_strength_bar(self):
        with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes") as getpass, \
                unittest.mock.patch("cryptoluggage.__main__.print_strength_bar") as bar:
            luggage, out, code = self._create("fido", mode="nopin")
        self.assertIsNone(code, msg=out)
        luggage.close()
        getpass.assert_not_called()
        bar.assert_not_called()
        self.assertEqual(self.prompts, [])           # the touch is the confirmation: no typed word
        self.assertIn("NO passphrase", out)

    def test_fido_asks_no_typed_confirmation(self):
        luggage, out, code = self._create("fido", mode="nopin", typed=())
        self.assertIsNone(code, msg=out)
        luggage.close()
        self.assertEqual(self.prompts, [])

    def test_failed_enrolment_leaves_no_file(self):
        with unittest.mock.patch.object(Main, "trust_hw_key", return_value=False):
            luggage, out, code = self._create("fido", mode="nopin")
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self.assertIn("NOT created", out)
        self._assert_no_files()

    def test_failed_verification_leaves_no_file(self):
        with unittest.mock.patch("cryptoluggage.__main__._try_fido2_open", return_value=None):
            luggage, out, code = self._create("fido", mode="nopin")
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self.assertIn("reopening", out)
        self._assert_no_files()

    def test_pin_kind_makes_one_pin_slot_that_needs_the_pin(self):
        device = FakeCtap2Device(product_name="Fake Key", pin="1234")
        with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                 side_effect=lambda *a, **k: bytearray(b"1234")):
            luggage, out, code = self._create("fido", mode="pin", device=device)
        self.assertIsNone(code, msg=out)
        try:
            slots = luggage.list_keyslots()
            self.assertEqual([(s["type"], s["uv"]) for s in slots], [("fido2", "required")])
        finally:
            luggage.close()
        self.assertEqual(self.prompts, [])           # still no typed word
        self.assertIn("PIN", out)

    def test_pin_kind_on_a_key_without_a_pin_leaves_no_file(self):
        device = FakeCtap2Device(product_name="Fake Key", pin=None)
        luggage, out, code = self._create("fido", mode="pin", device=device)
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self.assertIn("ykman fido access change-pin", out)
        self._assert_no_files()
        self.assertEqual(device.touch_count, 0)

    def test_nopin_kind_on_an_always_uv_key_leaves_no_file(self):
        device = FakeCtap2Device(product_name="Fake Key", pin="1234", always_uv=True)
        luggage, out, code = self._create("fido", mode="nopin", device=device)
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self.assertIn("alwaysUv", out)
        self._assert_no_files()

    def test_fido_needs_one_of_the_two_modes(self):
        luggage, out, code = self._create("fido", typed=())
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self.assertIn("--fido2-nopin", out)
        self._assert_no_files()

    def test_mode_and_no_auth_refused_for_fido(self):
        for kwargs in ({"mode": "machine"}, {"no_auth": True}):
            luggage, out, code = self._create("fido", typed=(), **kwargs)
            self.assertIsNone(luggage)
            self.assertNotEqual(code, 0)
            self._assert_no_files()

    def test_other_keyslot_kinds_refused(self):
        luggage, out, code = self._create("password", typed=())
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self._assert_no_files()


class TestTpmOnlyCreate(_Base):
    def _check(self, mode, confirm, binding, **kwargs):
        luggage, out, code = self._create("tpm", mode=mode, typed=("HARDWARE",), **kwargs)
        self.assertIsNone(code, msg=out)
        luggage.close()
        self.assertEqual(Luggage.public_keyslot_counts(self.path), {"tpm2": 1})
        reopened = Luggage(path=self.path, passphrase=None, try_tpm=True, try_fido2=False)
        try:
            slots = reopened.list_keyslots()
            self.assertEqual([s["type"] for s in slots], ["tpm2"])
            self.assertEqual(slots[0]["pcr_binding"], binding)
        finally:
            reopened.close()

    def test_wrong_confirmation_word_leaves_no_file(self):
        luggage, out, code = self._create("tpm", mode="machine", typed=("nope",))
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self._assert_no_files()

    def test_machine(self):
        self._check("machine", "MACHINE", "machine")

    def test_os(self):
        self._check("os", "OS", "os")

    def test_machine_no_auth(self):
        self._check("machine", "MACHINE", "machine", no_auth=True)

    def test_session_refused(self):
        luggage, out, code = self._create("tpm", mode="session", typed=())
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self.assertIn("session", out)
        self._assert_no_files()

    def test_missing_mode_refused(self):
        luggage, out, code = self._create("tpm", mode=None, typed=())
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self._assert_no_files()

    def test_failed_enrolment_leaves_no_file(self):
        with unittest.mock.patch.object(Main, "add_tpm", return_value=False):
            luggage, out, code = self._create("tpm", mode="machine")
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self._assert_no_files()

    def test_no_tpm_access_leaves_no_file(self):
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPM_BACKEND": "none"}):
            luggage, out, code = self._create("tpm", mode="machine",
                                              typed=("HARDWARE",))
        self.assertIsNone(luggage)
        self.assertNotEqual(code, 0)
        self._assert_no_files()


class TestCliSurface(unittest.TestCase):
    def _run(self, *args, stdin=""):
        return subprocess.run([sys.executable, "-m", "cryptoluggage", *args], input=stdin,
                              text=True, capture_output=True, cwd=_REPO, timeout=120)

    def test_help_lists_the_new_options(self):
        for argv in (["create", "-h"], ["luggage", "create", "-h"]):
            result = self._run(*argv)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            for option in ("--fido2-nopin", "--fido2-pin", "--tpm-machine", "--tpm-os"):
                self.assertIn(option, result.stdout, msg=" ".join(argv))

    def test_truncated_help_flag_still_shows_the_boxed_help(self):
        for flag in ("--hel", "--he", "--help"):
            result = self._run("create", flag)
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            self.assertIn("Syntax: cl create <luggage>", result.stdout, msg=flag)

    def test_the_three_options_exclude_each_other_and_create_nothing(self):
        path = os.path.join(tempfile.mkdtemp(prefix="cl-hwcli-"), "x.lug")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        result = self._run("create", path, "--tpm-os", "--fido2-nopin")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(os.path.exists(path))

    def test_removed_fido2_spelling_is_refused_in_one_line(self):
        path = os.path.join(tempfile.mkdtemp(prefix="cl-hwcli-"), "x.lug")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        for argv in (["create", path, "--fido2"], ["luggage", "create", path, "--fido2"]):
            result = self._run(*argv)
            self.assertNotEqual(result.returncode, 0, msg=argv)
            self.assertIn("--fido2-nopin", result.stdout, msg=result.stdout + result.stderr)
            self.assertIn("--fido2-pin", result.stdout)
            self.assertNotIn("Traceback", result.stdout + result.stderr)
            self.assertFalse(os.path.exists(path))

    def test_old_option_names_are_gone(self):
        path = os.path.join(tempfile.mkdtemp(prefix="cl-hwcli-"), "x.lug")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        for old in (["--keyslot", "tpm"], ["--mode", "os"], ["--no-auth"]):
            result = self._run("create", path, *old)
            self.assertNotEqual(result.returncode, 0, msg=old)
            self.assertFalse(os.path.exists(path))

    def test_plain_create_still_makes_one_passphrase_slot(self):
        path = os.path.join(tempfile.mkdtemp(prefix="cl-hwcli-"), "x.lug")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        password = "correct-horse-battery-staple-9271"
        result = self._run("create", path,
                           stdin=f"{password}\n{password}\n")
        self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
        self.assertEqual(Luggage.public_keyslot_counts(path), {"passphrase": 1})


class TestOpenWithoutPassphraseSlot(_Base):
    def test_open_failure_is_a_clear_message_not_a_prompt_or_traceback(self):
        luggage, out, code = self._create("fido", mode="nopin")
        self.assertIsNone(code, msg=out)
        luggage.close()
        from cryptoluggage.__main__ import _open_luggage_or_exit
        buf = io.StringIO()
        with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes") as getpass, \
                unittest.mock.patch("cryptoluggage.__main__._try_fido2_open", return_value=None), \
                contextlib.redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
            _open_luggage_or_exit(self.path)
        self.assertNotEqual(ctx.exception.code, 0)
        getpass.assert_not_called()
        self.assertIn("no passphrase", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
