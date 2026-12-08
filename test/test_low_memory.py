#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The low-memory preset: `Luggage.create_new(low_memory=True)` and `cl create --low-memory`.

For a device that cannot spare the default 2 GiB: Argon2id with 64 MiB and 3 passes. It is never the default, creating
one always warns, it keeps working after a passphrase change, and `cl info` says so.
"""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
import unittest.mock
import warnings

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import cryptoluggage
from cryptoluggage import Luggage, LuggageParams, LowMemoryKdfWarning, InvalidLuggageParamsError
from cryptoluggage import __main__ as cli

PASS = b"correct horse battery staple 1"


def pw(value=PASS):
    return bytearray(value)


class Base(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="cl-lowmem-")
        self.addCleanup(shutil.rmtree, self._dir, True)
        self.path = os.path.join(self._dir, "low.lug")


class TestLibrary(Base):
    def test_the_preset_is_rfc_9106s_second_option_and_much_cheaper_than_the_default(self):
        self.assertEqual(LuggageParams.low_memory_argon2_memory_cost_kib, 64 * 1024)
        self.assertEqual(LuggageParams.low_memory_argon2_time_cost, 3)
        default_cost = LuggageParams.default_argon2_memory_cost_kib * LuggageParams.default_argon2_time_cost
        low_cost = LuggageParams.low_memory_argon2_memory_cost_kib * LuggageParams.low_memory_argon2_time_cost
        self.assertGreater(default_cost / low_cost, 10)         # "about 11 times", as the warning says
        self.assertGreaterEqual(LuggageParams.low_memory_argon2_memory_cost_kib, LuggageParams.min_argon2_memory_cost_kib)

    def test_creating_one_warns_and_uses_the_preset(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            luggage = Luggage.create_new(self.path, pw(), low_memory=True)
        luggage.close()
        said = [str(w.message) for w in caught if issubclass(w.category, LowMemoryKdfWarning)]
        self.assertEqual(len(said), 1, caught)
        self.assertIn("64 MiB", said[0])
        self.assertIn("2048 MiB", said[0])
        info = Luggage.inspect(self.path)
        self.assertEqual((info["kdf"], info["argon2_memory_cost_kib"], info["argon2_time_cost"]),
                         ("argon2id", 64 * 1024, 3))
        with Luggage(self.path, pw()) as reopened:                # and it opens with the passphrase
            self.assertTrue(reopened.params.is_low_memory)

    def test_it_cannot_be_combined_with_explicit_argon2_settings(self):
        for extra in ({"argon2_memory_cost_kib": 8192}, {"argon2_time_cost": 1}):
            with self.assertRaises(InvalidLuggageParamsError):
                Luggage.create_new(self.path, pw(), low_memory=True, **extra)
            self.assertFalse(os.path.lexists(self.path))

    def test_an_ordinary_cheap_luggage_does_not_warn(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            Luggage.create_new(self.path, pw(), argon2_memory_cost_kib=8192, argon2_time_cost=1).close()
        self.assertEqual([w for w in caught if issubclass(w.category, LowMemoryKdfWarning)], [])
        self.assertFalse(Luggage.inspect(self.path)["argon2_memory_cost_kib"] == 64 * 1024)

    def test_a_passphrase_change_keeps_it_low_memory(self):
        # Raising it to the default 2 GiB would make the file unopenable on the device it was made for.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", LowMemoryKdfWarning)
            luggage = Luggage.create_new(self.path, pw(), low_memory=True)
        luggage.change_passphrase(pw(b"another long passphrase 2"))
        luggage.close()
        info = Luggage.inspect(self.path)
        self.assertEqual((info["argon2_memory_cost_kib"], info["argon2_time_cost"]), (64 * 1024, 3))
        with Luggage(self.path, pw(b"another long passphrase 2")) as reopened:
            self.assertTrue(reopened.params.is_low_memory)


class TestCli(Base):
    def cl(self, *options, secrets=(PASS, PASS)):
        out = io.StringIO()
        secrets = list(secrets)
        with unittest.mock.patch.object(sys, "argv", ["cl", "create", self.path, *options]), \
                unittest.mock.patch.object(cli, "getpass_bytes", side_effect=lambda *a: pw(secrets.pop(0))), \
                unittest.mock.patch.object(cli, "_print_system_banner"), \
                contextlib.redirect_stdout(out), warnings.catch_warnings(record=True) as caught, \
                self.assertRaises(SystemExit) as exit_:
            warnings.simplefilter("always")
            cli.__main__()
        return exit_.exception.code, out.getvalue(), caught

    def test_cl_create_low_memory_warns_before_asking_for_the_passphrase(self):
        code, said, caught = self.cl("--low-memory")
        self.assertIn(code, (0, None), said)
        self.assertIn("Low-memory luggage", said)
        self.assertIn("64 MiB", said)
        self.assertIn("11 times", said)
        self.assertLess(said.index("Low-memory luggage"), said.index("bits"))     # before the strength bar
        self.assertEqual([w for w in caught if issubclass(w.category, LowMemoryKdfWarning)], [])   # said once, not twice
        info = Luggage.inspect(self.path)
        self.assertEqual((info["argon2_memory_cost_kib"], info["argon2_time_cost"]), (64 * 1024, 3))

    def test_cl_create_low_memory_is_refused_for_a_hardware_only_luggage(self):
        for flag in ("--tpm-machine", "--tpm-os", "--fido2-nopin", "--fido2-pin"):
            code, said, _ = self.cl("--low-memory", flag)
            self.assertEqual(code, -1)
            self.assertIn("--low-memory only applies to a passphrase", said)
            self.assertFalse(os.path.lexists(self.path))

    def test_the_strength_bar_counts_the_lower_cost(self):
        low = cli._slot_guesses_per_second({"kdf": "argon2id", "argon2_memory_cost_kib": 64 * 1024, "argon2_time_cost": 3})
        self.assertGreater(low, 10 * cli._ASSUMED_OFFLINE_GUESSES_PER_SECOND)
        self.assertEqual(cli._format_crack_time(44), "hours")                  # against the default cost
        self.assertEqual(cli._format_crack_time(44, low), "seconds")           # against the low-memory one


if __name__ == "__main__":
    unittest.main()
