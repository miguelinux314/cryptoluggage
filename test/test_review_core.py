"""Regression tests for the core findings of the 2026-11-28 security review: the pre-3.1.0 unpickler, and (further
below) the smaller core fixes. Everything runs on throw-away files; nothing privileged and no hardware."""
import base64
import contextlib
import io
import json
import os
import pickle
import shutil
import sqlite3
import tempfile
import unittest
import warnings
from unittest import mock

import isolated_env  # noqa: F401

from cryptoluggage import Luggage
from cryptoluggage import model
import cryptoluggage.__main__ as cm
from cryptoluggage.passkey_keyslot import PasskeyFactor
from cryptoluggage import luggage as luggage_module
from cryptoluggage.luggage import InvalidLuggageParamsError, LuggageParams, SecretsDict, restricted_loads

FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
PICKLED_FIXTURE = "published_3.0.3_pickled.lug"
FIXTURE_PASSPHRASE = "fixture-test-password-3x"


def _class_attribute_write(module: str, name: str, attribute: str, value: int) -> bytes:
    """Opcodes (protocol 0 style) that fetch the CLASS with GLOBAL and BUILD it with (None, {attribute: value}), which
    makes pickle call setattr(cls, attribute, value); then drop it from the stack."""
    return (b"c" + module.encode() + b"\n" + name.encode() + b"\n"
            + b"N(S'" + attribute.encode() + b"'\nI" + str(value).encode() + b"\nd\x86b0")


class TestUnpicklerCannotChangeClasses(unittest.TestCase):

    CLASSES = (("cryptoluggage.luggage", "SecretsDict", SecretsDict),
               ("cryptoluggage.model", "Dir", model.Dir),
               ("cryptoluggage.model", "File", model.File),
               ("sortedcontainers.sorteddict", "SortedDict", model.sortedcontainers.SortedDict))

    def test_params_blob_cannot_change_library_defaults(self):
        for attribute in ("default_argon2_memory_cost_kib", "min_argon2_memory_cost_kib", "max_iterations", "pwned"):
            with self.subTest(attribute=attribute):
                before = getattr(LuggageParams, attribute, None)
                payload = (b"\x80\x04"
                           + _class_attribute_write("cryptoluggage.luggage", "LuggageParams", attribute, 7)
                           + b"N.")
                with self.assertRaises(InvalidLuggageParamsError):
                    LuggageParams.loads(payload, legacy=True)
                self.assertEqual(getattr(LuggageParams, attribute, None), before)

    def test_crafted_pickled_file_is_refused_and_cannot_weaken_the_kdf(self):
        """The reviewer's end-to-end attack: two writes in front of a genuine pickled parameters row."""
        directory = tempfile.mkdtemp(prefix="cl-review-")
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "crafted.lug")
        shutil.copyfile(os.path.join(FIXTURES_DIR, PICKLED_FIXTURE), path)
        conn = sqlite3.connect(path)
        (blob,), = conn.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,)).fetchall()
        prefix = (_class_attribute_write("cryptoluggage.luggage", "LuggageParams",
                                         "default_argon2_memory_cost_kib", 8192)
                  + _class_attribute_write("cryptoluggage.luggage", "LuggageParams", "default_argon2_parallelism", 1))
        conn.execute("UPDATE token_store SET token=? WHERE id=?", (prefix + bytes(blob), Luggage.params_id))
        conn.commit()
        conn.close()
        before = (LuggageParams.default_argon2_memory_cost_kib, LuggageParams.default_argon2_parallelism)
        with warnings.catch_warnings(), self.assertRaises(InvalidLuggageParamsError):
            warnings.simplefilter("ignore")
            Luggage(path, FIXTURE_PASSPHRASE, legacy=True)
        self.assertEqual((LuggageParams.default_argon2_memory_cost_kib, LuggageParams.default_argon2_parallelism),
                         before)

    def test_params_blob_resolves_nothing_but_the_stand_in(self):
        for obj in (model.sortedcontainers.SortedDict(), model.Dir("x"), SecretsDict.__new__(SecretsDict)):
            with self.subTest(type=type(obj).__name__):
                blob = b"\x80\x04c" + type(obj).__module__.encode() + b"\n" + type(obj).__name__.encode() + b"\n."
                with self.assertRaises(InvalidLuggageParamsError):
                    LuggageParams.loads(blob, legacy=True)

    def test_params_blob_values_are_type_checked(self):
        stand_in = b"ccryptoluggage.luggage\nLuggageParams\n)\x81"              # an instance, via NEWOBJ
        wrong = {
            "no values": b"\x80\x04" + stand_in + b".",
            "salt is text": b"\x80\x04" + stand_in + b"}(X\x0f\x00\x00\x00master_key_saltX\x10\x00\x00\x00"
                            + b"s" * 16 + b"X\x15\x00\x00\x00master_key_iterationsK\x01ub.",
            "salt is None": b"\x80\x04" + stand_in + b"}(X\x0f\x00\x00\x00master_key_saltN"
                            + b"X\x15\x00\x00\x00master_key_iterationsK\x01ub.",
            "not an object": pickle.dumps({"master_key_salt": b"s" * 16, "master_key_iterations": 1}),
            "truncated": b"\x80\x04" + stand_in,
            "garbage": b"\x80\x04\xff\xfe",
        }
        for label, blob in wrong.items():
            with self.subTest(label):
                with self.assertRaises(InvalidLuggageParamsError):
                    LuggageParams.loads(blob, legacy=True)

    def test_secrets_and_tree_pickles_cannot_change_classes(self):
        for module, name, cls in self.CLASSES:
            with self.subTest(cls=name):
                payload = b"\x80\x04" + _class_attribute_write(module, name, "cl_review_marker", 7) + b"N."
                with self.assertRaises(pickle.UnpicklingError):
                    restricted_loads(payload)
                self.assertFalse(hasattr(cls, "cl_review_marker"))

    def test_every_mutating_opcode_refuses_a_class_target(self):
        target = b"cbuiltins\nlist\n"
        payloads = {
            "APPEND": target + b"K\x01a.", "APPENDS": target + b"(K\x01e.",
            "SETITEM": target + b"K\x01K\x02s.", "SETITEMS": target + b"(K\x01K\x02u.",
            "ADDITEMS": target + b"(K\x01\x90.", "BUILD": target + b"}b.",
        }
        for label, payload in payloads.items():
            with self.subTest(label):
                with self.assertRaisesRegex(pickle.UnpicklingError, "change a class"):
                    restricted_loads(b"\x80\x04" + payload)

    def test_ordinary_trees_and_secrets_still_load(self):
        root = model.Dir("")
        folder = model.Dir("folder", parent=root)
        folder.children["file"] = model.File("file", parent=folder, token_id=7)
        root.children["folder"] = folder
        for protocol in (3, 4, pickle.HIGHEST_PROTOCOL):
            with self.subTest(protocol=protocol):
                loaded = restricted_loads(pickle.dumps(root, protocol=protocol))
                self.assertEqual(loaded.children["folder"].children["file"].token_id, 7)
                self.assertIs(loaded.children["folder"].parent, loaded)
                self.assertEqual(restricted_loads(pickle.dumps({"a": "b" * 100000}, protocol=protocol)),
                                 {"a": "b" * 100000})


CHEAP_ARGON2 = {"default_argon2_memory_cost_kib": 8 * 1024, "default_argon2_parallelism": 1}


class ScratchDirectory(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-review-core-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        cheap = mock.patch.multiple(LuggageParams, **CHEAP_ARGON2)
        cheap.start()
        self.addCleanup(cheap.stop)


class TestFailedCreationKeepsAnOldBackup(ScratchDirectory):
    """Core F4: "<path>.bak" is what cryptoluggage 4.0.0 and earlier called the user's backup."""

    def test_a_failed_hardware_only_creation_keeps_an_existing_bak(self):
        path = os.path.join(self.dir, "vault.lug")
        with open(path + ".bak", "wb") as handle:
            handle.write(b"the only backup of an earlier Luggage")
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPM_BACKEND": "none"}), \
                mock.patch.object(cm.prompt_toolkit, "prompt", return_value="HARDWARE"), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cm._create_hardware_only_luggage(path, keyslot="tpm", mode="machine", no_auth=False)
        self.assertIn("NOT created", out.getvalue())
        self.assertEqual(sorted(os.listdir(self.dir)), ["vault.lug.bak"])
        with open(path + ".bak", "rb") as handle:
            self.assertEqual(handle.read(), b"the only backup of an earlier Luggage")


class TestPublicProbesWithSpecialPaths(ScratchDirectory):
    """Core F6: '#', '?' and '%' in a path have a meaning in a sqlite `file:` URI."""

    NAMES = ("plain.lug", "notes #1.lug", "what?.lug", "100%.lug", "a%41.lug", "q?mode=rw.lug", "sp ace é.lug")
    PASSPHRASE = "a passphrase for this test only"

    def test_every_probe_reads_the_file_it_was_given_and_creates_nothing(self):
        for name in self.NAMES:
            with self.subTest(name=name):
                directory = tempfile.mkdtemp(dir=self.dir)
                path = os.path.join(directory, name)
                with Luggage._create_new_for_tests(path=path, passphrase=self.PASSPHRASE, kdf="pbkdf2",
                                                   allow_pbkdf2=True) as luggage:
                    # A passkey slot and a FIDO2-shaped one (nothing has to open them here).
                    luggage.enroll_keyslot(PasskeyFactor(b"c" * 32, os.urandom(32), salt=b"s" * 32, uv=True))
                self.assertEqual(Luggage.public_keyslot_counts(path), {"passphrase": 1, "passkey": 1})
                self.assertEqual([slot["kind"] for slot in Luggage.public_keyslots(path)], ["passphrase", "passkey"])
                self.assertEqual(len(Luggage.public_passkeys(path)), 1)
                self.assertFalse(Luggage.tpm_keyslots_present(path))
                self.assertFalse(Luggage.fido2_keyslots_present(path))
                self.assertEqual(Luggage.public_fido2_uv_hints(path), set())
                self.assertEqual(os.listdir(directory), [name])

    def test_probes_of_a_missing_file_create_nothing(self):
        for name in self.NAMES:
            path = os.path.join(self.dir, name)
            self.assertIsNone(Luggage.public_keyslot_counts(path))
            self.assertIsNone(Luggage.public_keyslots(path))
            self.assertFalse(Luggage.tpm_keyslots_present(path))
            self.assertEqual(Luggage.public_fido2_uv_hints(path), set())
        self.assertEqual(os.listdir(self.dir), [])

    def test_a_tpm_and_a_fido2_shaped_slot_are_found_whatever_the_name(self):
        """The two gates `cl open` consults before it tries the TPM or a key at all, on a hand-built slot list."""
        raw = json.dumps([
            {"params": {}, "uv": "required", "wrapped_key": base64.b64encode(b"opaque").decode(), "slot_id": "a"},
            {"params": {}, "wrapped_key": base64.b64encode(b'{"t": "tpm2-sealed"}').decode(), "slot_id": "b"},
        ]).encode()
        for name in self.NAMES:
            with self.subTest(name=name):
                path = os.path.join(self.dir, name)
                shutil.copyfile(os.path.join(FIXTURES_DIR, "published_3.1.4.lug"), path)
                with mock.patch.object(Luggage, "_public_keyslots_raw_from", return_value=raw):
                    self.assertTrue(Luggage.tpm_keyslots_present(path))
                    self.assertTrue(Luggage.fido2_keyslots_present(path))
                    self.assertEqual(Luggage.public_fido2_uv_hints(path), {"required"})


if __name__ == "__main__":
    unittest.main()
