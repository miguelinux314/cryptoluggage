"""A format_version 2 luggage_id must be the public identity key derived from the master key (security review
2026-11-28, core F3). It sits in the unauthenticated parameters row, not every keyslot depends on it (a TPM slot bound
to PCRs alone does not) and the rollback detector finds its record by it, so an older copy of a file under another ID
used to open without a warning.

The first duty of the check is to refuse nothing legitimately made. Fake TPM and software security key only."""
import sys
import contextlib
import hashlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
import warnings
from unittest import mock

import isolated_env  # noqa: F401

import test_serve
from fake_fido2 import FakeCtap2Device
from cryptoluggage import Luggage, LuggageIntegrityError, PossibleRollbackDetected, PassphraseFactor
import cryptoluggage.__main__ as cm
from cryptoluggage import luggage as library
from cryptoluggage import serve
from cryptoluggage.luggage import LuggageParams
from cryptoluggage.tpm_keyslot import Tpm2Factor

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(TEST_DIR, "fixtures")
PASS = "a passphrase for this test only"
OLD_3X_PASS = "fixture-test-password-3x"
V2_FIXTURE_PASS = "fixture-test-password-v2"
CHEAP_ARGON2 = {"default_argon2_memory_cost_kib": 8 * 1024, "default_argon2_parallelism": 1}


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-luggage-id-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.anchors = os.path.join(self.dir, "local-state")
        os.mkdir(self.anchors)
        env = mock.patch.dict(os.environ, {
            "CRYPTOLUGGAGE_ANCHOR_DIR": self.anchors, "CRYPTOLUGGAGE_RUNTIME_DIR": self.dir,
            "CRYPTOLUGGAGE_TPM_BACKEND": "direct",
            "CRYPTOLUGGAGE_TPMD_TOOLDIR": os.path.join(TEST_DIR, "fake_tpm2")})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("CRYPTOLUGGAGE_NO_TPM", None)
        cheap = mock.patch.multiple(LuggageParams, **CHEAP_ARGON2)
        cheap.start()
        self.addCleanup(cheap.stop)
        quiet = warnings.catch_warnings()
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        warnings.simplefilter("ignore", DeprecationWarning)
        self.path = os.path.join(self.dir, "a.lug")

    def create(self, path=None):
        luggage = Luggage.create_new(path or self.path, PASS)
        luggage.secrets["k"] = "v"
        return luggage

    def pcr_only_tpm_luggage(self):
        """self.path opened by nothing but a TPM keyslot bound to PCRs alone."""
        with self.create() as luggage:
            passphrase_slot = luggage.list_keyslots()[0]["slot_id"]
            luggage.enroll_keyslot(Tpm2Factor(bind="machine", require_auth=False))
        with self.open_by_tpm() as luggage:
            luggage.revoke_keyslot(passphrase_slot)

    def open_by_tpm(self, path=None, **kwargs):
        return Luggage(path or self.path, passphrase=None, try_tpm=True, try_fido2=False, **kwargs)


class TestLegitimateLuggagesOpen(Base):
    """However a Luggage comes to be, and whatever is then done to it, it opens again."""

    def assertOpens(self, passphrase=PASS, path=None, **kwargs):
        kwargs.setdefault("try_tpm", False)
        kwargs.setdefault("try_fido2", False)
        with Luggage(path or self.path, passphrase, **kwargs) as luggage:
            derived = library._identity_private_key(luggage._raw_master_key_bytes()).public_key().public_bytes_raw()
            self.assertEqual(luggage.params.luggage_id, derived.hex())
            self.assertEqual(luggage.params.format_version, 2)
            luggage.check()
            return luggage.params.luggage_id

    def test_new_and_after_every_change(self):
        self.create().close()
        luggage_id = self.assertOpens()
        with Luggage(self.path, PASS) as luggage:
            added = luggage.enroll_keyslot(PassphraseFactor("a second passphrase for this test"))
        self.assertEqual(self.assertOpens("a second passphrase for this test"), luggage_id)
        with Luggage(self.path, PASS) as luggage:
            luggage.revoke_keyslot(added)
        self.assertEqual(self.assertOpens(), luggage_id)
        with Luggage(self.path, PASS) as luggage:
            luggage.change_passphrase("changed passphrase for this test")
        self.assertEqual(self.assertOpens("changed passphrase for this test"), luggage_id)
        # Parameters passed in by the caller never bring an ID of their own, nor lose the one there is.
        for given in (None, "ab" * 2592):
            with Luggage(self.path, "changed passphrase for this test") as luggage:
                params = LuggageParams(format_version=2)
                params.luggage_id = given
                luggage.change_passphrase("changed passphrase for this test", params=params)
            self.assertEqual(self.assertOpens("changed passphrase for this test"), luggage_id)
        with Luggage(self.path, "changed passphrase for this test") as luggage:
            for number in range(40):
                luggage.secrets[f"filler {number}"] = "x" * 3000
            for number in range(40):
                del luggage.secrets[f"filler {number}"]
            luggage.compact(force=True)
        self.assertEqual(self.assertOpens("changed passphrase for this test"), luggage_id)

    def test_backup_and_file_copy(self):
        clone = os.path.join(self.dir, "clone.lug")
        with self.create() as luggage:
            luggage.clone_to(clone, "passphrase of the backup, for this test")
        self.assertNotEqual(self.assertOpens("passphrase of the backup, for this test", path=clone),
                            self.assertOpens())
        copy = os.path.join(self.dir, "copy.lug")
        shutil.copyfile(self.path, copy)
        self.assertOpens(path=copy)

    def test_upgraded_from_the_published_releases(self):
        for fixture, pickled in (("published_3.1.4.lug", False), ("published_3.0.3_pickled.lug", True)):
            with self.subTest(fixture):
                path = os.path.join(self.dir, fixture)
                shutil.copyfile(os.path.join(FIXTURES, fixture), path)
                with contextlib.redirect_stdout(io.StringIO()), Luggage(path, OLD_3X_PASS, legacy=pickled) as luggage:
                    luggage.upgrade_format(OLD_3X_PASS)
                self.assertOpens(OLD_3X_PASS, path=path)

    def test_hardware_only_creation_with_a_security_key(self):
        server = serve.Server(None, None, fido2_device=FakeCtap2Device(), log=io.StringIO())
        server.emit = lambda event: None
        server._create_hardware_only(self.path, "fido2-nopin").close()
        with Luggage(self.path, passphrase=None, try_tpm=False, fido2_interaction=cm.CliFido2Interaction(),
                     fido2_device=server._fido2_device) as luggage:
            self.assertEqual(luggage._unlocked_slot_type, "fido2")

    @unittest.skipIf(sys.platform == "win32", "TPM keyslots are Linux only")
    def test_hardware_only_creation_with_the_tpm(self):
        server = serve.Server(None, None, log=io.StringIO())
        server.emit = lambda event: None
        with contextlib.redirect_stdout(io.StringIO()):
            server._create_hardware_only(self.path, "tpm-machine").close()
        with self.open_by_tpm() as luggage:
            self.assertEqual(luggage._unlocked_slot_type, "tpm2")

    @unittest.skipIf(sys.platform == "win32", "TPM keyslots are Linux only")
    def test_a_pcr_only_tpm_slot(self):
        self.pcr_only_tpm_luggage()
        with self.open_by_tpm() as luggage:
            self.assertEqual(luggage._unlocked_slot_type, "tpm2")

    def test_files_made_before_the_check_existed(self):
        """Written by the development code of before this check (see the fixtures' generator)."""
        for fixture, how in (("v2_passphrase_before_id_check.lug", {"passphrase": V2_FIXTURE_PASS, "try_tpm": False}),
                             ("v2_pcr_only_tpm_before_id_check.lug", {"passphrase": None, "try_tpm": True})):
            if how["try_tpm"] and sys.platform == "win32":
                continue        # TPM keyslots are Linux only
            with self.subTest(fixture):
                path = os.path.join(self.dir, fixture)
                shutil.copyfile(os.path.join(FIXTURES, fixture), path)
                with Luggage(path, try_fido2=False, **how) as luggage:
                    self.assertEqual(dict(luggage.secrets), {"k": "v"})
                    derived = library._identity_private_key(luggage._raw_master_key_bytes()).public_key()
                    self.assertEqual(luggage.params.luggage_id, derived.public_bytes_raw().hex())


class TestAnIdThatIsNotTheKeysIsRefused(Base):

    def set_id(self, luggage_id, path=None):
        """Replace the ID in the plaintext parameters row (None: remove it), as anyone who can write the file can."""
        with contextlib.closing(sqlite3.connect(path or self.path)) as conn, conn:
            token, = conn.execute("SELECT token FROM token_store WHERE id=?", (Luggage.params_id,)).fetchone()
            params = json.loads(token)
            if luggage_id is None:
                del params["luggage_id"]
            else:
                params["luggage_id"] = luggage_id
            conn.execute("UPDATE token_store SET token=? WHERE id=?",
                         (json.dumps(params).encode("utf-8"), Luggage.params_id))

    def local_state(self):
        state = {}
        for directory, _, names in os.walk(self.anchors):
            for name in names:
                state[os.path.relpath(os.path.join(directory, name), self.anchors)] = sha256(
                    os.path.join(directory, name))
        return state

    def another_luggages_id(self):
        path = os.path.join(self.dir, "other.lug")
        self.create(path).close()
        return Luggage.inspect(path)["luggage_id"]

    def bad_ids(self):
        """label -> (the stored ID, what the message must say)."""
        return {"made up": ("0123456789abcdef" * 324, "does not belong to its master key"),
                "another Luggage's": (self.another_luggages_id(), "does not belong to its master key"),
                "missing": (None, "it has no ID"),
                "32 characters": ("0123456789abcdef" * 2, "32 characters long")}

    @contextlib.contextmanager
    def assertRefusedWithoutATrace(self, path=None):
        """Whatever the block does leaves the file byte for byte, makes no file beside it and does not touch the local
        rollback records."""
        path = path or self.path
        before = sha256(path), self.local_state(), sorted(os.listdir(os.path.dirname(path)))
        yield
        self.assertEqual((sha256(path), self.local_state(), sorted(os.listdir(os.path.dirname(path)))), before)

    def rolled_back_copy(self):
        """An older copy of a PCR-only TPM Luggage, over a newer one this machine has a record of."""
        self.pcr_only_tpm_luggage()
        with self.open_by_tpm() as luggage:
            luggage.secrets["k"] = "old value"
        shutil.copyfile(self.path, self.path + ".snapshot")
        with self.open_by_tpm() as luggage:
            luggage.secrets["k"] = "rotated value"
        shutil.copyfile(self.path + ".snapshot", self.path)

    @unittest.skipIf(sys.platform == "win32", "TPM keyslots are Linux only")
    def test_the_rollback_that_used_to_pass(self):
        bad = self.bad_ids()
        self.rolled_back_copy()
        with self.assertRaises(PossibleRollbackDetected):             # with its own ID, as before
            self.open_by_tpm()
        for label, (luggage_id, message) in bad.items():
            with self.subTest(label):
                shutil.copyfile(self.path + ".snapshot", self.path)
                self.set_id(luggage_id)
                for kwargs in ({}, {"accept_rollback": True}, {"update_rollback_detector": False}):
                    with self.assertRefusedWithoutATrace():
                        with self.assertRaises(LuggageIntegrityError) as caught:
                            self.open_by_tpm(**kwargs)
                    self.assertIn(message, str(caught.exception))
                    self.assertIn("Refusing to open it; the file was not changed", str(caught.exception))
        shutil.copyfile(self.path + ".snapshot", self.path)           # and the record still guards the real ID
        with self.assertRaises(PossibleRollbackDetected):
            self.open_by_tpm()

    @unittest.skipIf(sys.platform == "win32", "TPM keyslots are Linux only")
    def test_the_lock_is_released_after_a_refusal(self):
        self.pcr_only_tpm_luggage()
        original = sha256(self.path)
        shutil.copyfile(self.path, self.path + ".good")
        self.set_id("0123456789abcdef" * 324)
        for _ in range(2):                                            # not LuggageInUseError the second time
            with self.assertRaises(LuggageIntegrityError):
                self.open_by_tpm()
        shutil.copyfile(self.path + ".good", self.path)
        self.assertEqual(sha256(self.path), original)
        self.open_by_tpm().close()

    def test_a_passphrase_open_refuses_it_too(self):
        """A passphrase slot is itself bound to the ID: a replaced one already fails to unwrap. A missing or short one
        is refused before anything is unlocked."""
        self.create().close()
        for label, (luggage_id, message) in self.bad_ids().items():
            with self.subTest(label):
                shutil.copyfile(self.path, self.path + ".good")
                self.set_id(luggage_id)
                with self.assertRefusedWithoutATrace():
                    expected = (LuggageIntegrityError if luggage_id is None or len(luggage_id) != 5184
                                else (LuggageIntegrityError, library.BadPasswordOrCorruptedException))
                    with self.assertRaises(expected):
                        Luggage(self.path, PASS, try_tpm=False, try_fido2=False)
                shutil.copyfile(self.path + ".good", self.path)

    @unittest.skipIf(sys.platform == "win32", "TPM keyslots are Linux only")
    def test_the_other_unlock_path_of_the_library_checks_it(self):
        self.pcr_only_tpm_luggage()
        luggage_id = "0123456789abcdef" * 324
        self.set_id(luggage_id)
        with contextlib.closing(sqlite3.connect(self.path)) as conn, self.assertRaises(LuggageIntegrityError):
            Luggage._v2_unlock(conn.cursor(), [Tpm2Factor()], luggage_id)

    @unittest.skipIf(sys.platform == "win32", "TPM keyslots are Linux only")
    def test_cl_open_and_cl_info_check_say_what_is_wrong(self):
        bad = self.bad_ids()
        self.pcr_only_tpm_luggage()
        shutil.copyfile(self.path, self.path + ".good")
        for label, (luggage_id, message) in bad.items():
            for read_only in (False, True):                            # True: what `cl info --check` does
                with self.subTest(label, read_only=read_only):
                    shutil.copyfile(self.path + ".good", self.path)
                    self.set_id(luggage_id)
                    out = io.StringIO()
                    with self.assertRefusedWithoutATrace(), contextlib.redirect_stdout(out), \
                            self.assertRaises(SystemExit) as caught:
                        cm._open_luggage_or_exit(self.path, no_fido2=True, update_rollback_detector=not read_only)
                    self.assertNotEqual(caught.exception.code, 0)
                    self.assertIn("Cannot open", out.getvalue())
                    self.assertIn(message, out.getvalue())

    @unittest.skipIf(sys.platform == "win32", "TPM keyslots are Linux only")
    def test_cl_gui_says_what_is_wrong(self):
        bad = self.bad_ids()
        self.pcr_only_tpm_luggage()
        shutil.copyfile(self.path, self.path + ".good")
        for label, (luggage_id, message) in bad.items():
            with self.subTest(label):
                shutil.copyfile(self.path + ".good", self.path)
                self.set_id(luggage_id)
                gui = test_serve.InProcess()
                try:
                    with self.assertRefusedWithoutATrace():
                        error = gui.client.err("luggage.open", path=self.path, only="tpm")
                    self.assertEqual(error["code"], "invalid_luggage", error)
                    self.assertIn(message, error["message"])
                    self.assertIsNone(gui.server._luggage)
                finally:
                    gui.close()


if __name__ == "__main__":
    unittest.main()
