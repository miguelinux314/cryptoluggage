"""Luggages written by the PUBLISHED 3.x releases (PyPI) must upgrade without losing anything.

The two fixtures were written by cryptoluggage 3.1.4 (the last published release: format_version 1) and 3.0.3
(pickled parameters) as installed from PyPI; see test/fixtures/make_published_3x_fixtures.py. They use a
1000-iteration PBKDF2 and a test-only passphrase. They are always copied before being opened.
"""
import contextlib
import hashlib
import io
import os
import shutil
import sqlite3
import tempfile
import unittest
import warnings
from unittest import mock

import isolated_env  # noqa: F401

import cryptoluggage
import cryptoluggage.__main__ as cm
from cryptoluggage import Luggage
from cryptoluggage.luggage import InvalidLuggageParamsError, LuggageParams

FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
PASSPHRASE = "fixture-test-password-3x"
# fixture file -> are its parameters pickled (pre-3.1.0)?
FIXTURES = {"published_3.1.4.lug": False, "published_3.0.3_pickled.lug": True}
CHEAP_ARGON2 = {"default_argon2_memory_cost_kib": 8 * 1024, "default_argon2_parallelism": 1}


def _pattern(size):
    return b"".join(i.to_bytes(4, "big") for i in range(size // 4 + 1))[:size]


SECRETS = {
    "plain": "user: me\npass: hunter2",
    "empty-value": "",
    "": "empty name",
    "0": "digit name",
    "  spaced name  ": "  \t surrounding whitespace \t \n\n",
    "multi\nline name": "a\r\nb\rc\n",
    "controls": "".join(map(chr, range(32))) + "\x7f\x85  ",
    "unicode héllo 日本語 \U0001f511": "héllo wörld 日本語 \U0001f995",
    "é": "NFC name",
    "é": "NFD name",
    "quo\"tes'and\\backslash": "\\\"'`$(x);,",
    "secrets": "same as an internal item id",
    "tree": "same as an internal item id",
    "long": "0123456789" * 1000,
}
FILES = {
    "empty.bin": b"",
    "a/b/c/d/nested.txt": b"nested",
    "names/héllo 日本語 \U0001f995.txt": b"unicode name",
    "names/é.txt": b"NFC",
    "names/é.txt": b"NFD",
    "names/ lead and trail ": b"spaces",
    "names/.hidden": b"hidden",
    "names/new\nline": b"newline in name",
    "names/back\\slash": b"backslash in name",
    "names/tree": b"same as an internal item id",
    "sizes/one-node": _pattern(3900),
    "sizes/chained": _pattern(20000),
    "odd/..": b"a file literally named dot-dot",
}
DIRS = {"a", "a/b", "a/b/c", "a/b/c/d", "names", "sizes", "odd", "emptied", "made", "made/empty"}


def _sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _tree(luggage):
    """({path: content}, {dir path}) of everything stored."""
    files, dirs = {}, set()
    pending = [("", luggage.encrypted_fs.root)]
    while pending:
        prefix, node = pending.pop()
        for name, child in node.children.items():
            path = prefix + name
            if hasattr(child, "children"):
                dirs.add(path)
                pending.append((path + "/", child))
            else:
                files[path] = luggage.encrypted_fs.get_node("/" + path, load_contents=True)
    return files, dirs


class TestUpgradePublished3x(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cl-upgrade-3x-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        cheap = mock.patch.multiple(LuggageParams, **CHEAP_ARGON2)
        cheap.start()
        self.addCleanup(cheap.stop)
        quiet = warnings.catch_warnings()
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        warnings.simplefilter("ignore", DeprecationWarning)

    def _copy(self, name):
        path = os.path.join(self.tmp, name)
        shutil.copyfile(os.path.join(FIXTURES_DIR, name), path)
        return path

    def assertContents(self, luggage):
        self.assertEqual(dict(luggage.secrets), SECRETS)
        files, dirs = _tree(luggage)
        self.assertEqual(dirs, DIRS)
        self.assertEqual(sorted(files), sorted(FILES))
        for path, content in FILES.items():
            self.assertEqual(files[path], content, repr(path))

    def assertUpgraded(self, path):
        """A plain open - no legacy flag - gives format_version 2 with everything intact."""
        with Luggage(path, PASSPHRASE) as luggage:
            self.assertEqual(luggage.params.format_version, 2)
            self.assertContents(luggage)
            luggage.check()

    def test_library_upgrade_keeps_everything(self):
        for name, pickled in FIXTURES.items():
            with self.subTest(fixture=name):
                path = self._copy(name)
                with Luggage(path, PASSPHRASE, legacy=pickled) as luggage:
                    self.assertEqual(luggage.params.format_version, 1)
                    self.assertContents(luggage)
                    luggage.upgrade_format(PASSPHRASE)
                    luggage.compact(force=True)
                    self.assertContents(luggage)
                self.assertUpgraded(path)

    def test_wrong_passphrase_leaves_the_old_file_unchanged(self):
        for name, pickled in FIXTURES.items():
            with self.subTest(fixture=name):
                path = self._copy(name)
                before = _sha256_file(path)
                with self.assertRaises(cryptoluggage.BadPasswordOrCorruptedException):
                    Luggage(path, PASSPHRASE + "x", legacy=pickled)
                self.assertEqual(_sha256_file(path), before)
                if not pickled:
                    with Luggage(path, PASSPHRASE) as luggage:
                        with self.assertRaises(cryptoluggage.BadPasswordOrCorruptedException):
                            luggage.upgrade_format(PASSPHRASE + "x")
                    self.assertEqual(_sha256_file(path), before)

    def test_pickled_file_is_refused_without_the_legacy_flag(self):
        path = self._copy("published_3.0.3_pickled.lug")
        before = _sha256_file(path)
        with self.assertRaises(InvalidLuggageParamsError):
            Luggage(path, PASSPHRASE)
        self.assertEqual(_sha256_file(path), before)

    def _cli_open(self, path, legacy, passphrase=PASSPHRASE):
        """The function behind `cl open [--legacy]`, with the two things a human types."""
        out = io.StringIO()
        luggage = code = None
        with mock.patch.object(cm.prompt_toolkit, "prompt", return_value="UPGRADE"), \
                mock.patch.object(cm, "getpass_bytes",
                                  side_effect=lambda *a, **k: bytearray(passphrase.encode())), \
                contextlib.redirect_stdout(out):
            try:
                luggage = cm._open_luggage_or_exit(path, legacy=legacy, no_fido2=True, no_tpm=True)
            except SystemExit as ex:
                code = ex.code
        return luggage, code, out.getvalue()

    def test_cl_open_refuses_then_upgrades_with_legacy(self):
        for name in FIXTURES:
            with self.subTest(fixture=name):
                path = self._copy(name)
                before = _sha256_file(path)

                luggage, code, output = self._cli_open(path, legacy=False)
                self.assertIsNone(luggage)
                self.assertNotEqual(code, 0)
                self.assertIn("uses an old format", output)
                self.assertEqual(_sha256_file(path), before)

                luggage, code, output = self._cli_open(path, legacy=True, passphrase=PASSPHRASE + "x")
                self.assertIsNone(luggage)
                self.assertNotEqual(code, 0)
                self.assertEqual(_sha256_file(path), before)

                luggage, code, output = self._cli_open(path, legacy=True)
                self.assertIsNone(code, output)
                luggage.close()
                self.assertUpgraded(path)

    # --- secrets that are not text (only the 3.x library could store them) ----------------------------

    # label -> (name, value). format_version 2 holds text only: converting these gave a file that no longer opened
    # (or, for a name, silently renamed the secret).
    NOT_TEXT = {
        "int": ("k", 42), "float": ("k", 1.5), "none": ("k", None), "bool": ("k", True),
        "list": ("k", ["a", "b"]), "dict": ("k", {"a": "b"}), "tuple": ("k", ("a",)), "bytes": ("k", b"raw"),
        "int name": (7, "text value"),
    }

    def _with_secret(self, fixture, name, value):
        """A copy of the fixture that also holds secrets[name] = value, still format_version 1."""
        path = self._copy(fixture)
        with Luggage(path, PASSPHRASE, legacy=FIXTURES[fixture]) as luggage:
            if not isinstance(name, str):             # the dict is sorted: such a name cannot sit among text names
                for other in list(luggage.secrets):
                    del luggage.secrets[other]
            luggage.secrets[name] = value
        return path

    def _with_secret_keeping_the_format(self, fixture, name, value):
        """As _with_secret, but a pickled fixture keeps its pickled parameters (writing the secret rewrote them)."""
        path = self._with_secret(fixture, name, value)
        if FIXTURES[fixture]:
            query = "SELECT token FROM token_store WHERE id=?"
            with contextlib.closing(sqlite3.connect(os.path.join(FIXTURES_DIR, fixture))) as original:
                params, = original.execute(query, (Luggage.params_id,)).fetchone()
            with contextlib.closing(sqlite3.connect(path)) as conn, conn:
                conn.execute("UPDATE token_store SET token=? WHERE id=?", (params, Luggage.params_id))
        return path

    def test_upgrade_refuses_secrets_that_are_not_text_and_changes_nothing(self):
        for label, (name, value) in self.NOT_TEXT.items():
            with self.subTest(label):
                path = self._with_secret("published_3.1.4.lug", name, value)
                before = _sha256_file(path)
                with Luggage(path, PASSPHRASE) as luggage:
                    with self.assertRaises(InvalidLuggageParamsError) as caught:
                        luggage.upgrade_format(PASSPHRASE)
                    self.assertIn(repr(name), str(caught.exception))
                    self.assertIn(type(name if label == "int name" else value).__name__, str(caught.exception))
                    self.assertNotIn("text value", str(caught.exception))
                self.assertEqual(_sha256_file(path), before)
                with Luggage(path, PASSPHRASE) as luggage:
                    self.assertEqual(luggage.params.format_version, 1)
                    self.assertEqual(luggage.secrets[name], value)

    def test_upgrade_works_once_the_secret_is_text(self):
        path = self._with_secret("published_3.1.4.lug", "k", 42)
        with Luggage(path, PASSPHRASE) as luggage:
            del luggage.secrets["k"]
            luggage.upgrade_format(PASSPHRASE)
        self.assertUpgraded(path)

    def test_cl_open_legacy_refuses_secrets_that_are_not_text_without_a_traceback(self):
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture):
                path = self._with_secret(fixture, "k", 42)
                luggage, code, output = self._cli_open(path, legacy=True)
                self.assertIsNone(luggage)
                self.assertNotEqual(code, 0)
                self.assertIn("Cannot upgrade", output)
                self.assertIn("'k'", output)
                with Luggage(path, PASSPHRASE) as still_old:
                    self.assertEqual(still_old.params.format_version, 1)
                    self.assertEqual(still_old.secrets["k"], 42)

    def test_cl_open_legacy_refuses_before_writing_anything(self):
        """"Nothing was changed" must be true: for a pre-3.1.0 file too, whose parameters the library otherwise rewrites
        as JSON as soon as it is open."""
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture):
                path = self._with_secret_keeping_the_format(fixture, "k", 42)
                before = _sha256_file(path)
                luggage, code, output = self._cli_open(path, legacy=True)
                self.assertIsNone(luggage)
                self.assertNotEqual(code, 0)
                self.assertIn("Cannot upgrade", output)
                self.assertIn("Nothing was changed", output)
                self.assertNotIn("has been updated", output)
                self.assertEqual(_sha256_file(path), before)
                if FIXTURES[fixture]:
                    with self.assertRaises(InvalidLuggageParamsError):       # still the pickled format
                        Luggage(path, PASSPHRASE)

    def test_cl_open_legacy_upgrade_that_fails_half_way_changes_nothing(self):
        """The parameters are replaced in the upgrade's own transaction: whatever stops it leaves the old file."""
        for fixture in FIXTURES:
            with self.subTest(fixture=fixture):
                path = self._copy(fixture)
                before = _sha256_file(path)
                with mock.patch("cryptoluggage.luggage._write_node_or_chain",
                                side_effect=cryptoluggage.BadPasswordOrCorruptedException("broken half-way")):
                    luggage, code, output = self._cli_open(path, legacy=True)
                self.assertIsNone(luggage)
                self.assertNotEqual(code, 0)
                self.assertIn("broken half-way. Nothing was changed.", output)
                self.assertEqual(_sha256_file(path), before)

    def test_the_library_still_rewrites_pickled_parameters_on_a_legacy_open(self):
        path = self._copy("published_3.0.3_pickled.lug")
        before = _sha256_file(path)
        with contextlib.redirect_stdout(io.StringIO()):
            Luggage(path, PASSPHRASE, legacy=True).close()
        self.assertNotEqual(_sha256_file(path), before)
        with Luggage(path, PASSPHRASE) as luggage:                    # no flag needed any more
            self.assertEqual(luggage.params.format_version, 1)


if __name__ == "__main__":
    unittest.main()
