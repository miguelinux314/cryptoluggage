#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for the non-interactive attachment commands: `secret attach`, `secret extract`,
`secret detach` (shell dispatch and the one-shot CLI)."""

import contextlib
import io
import os
import shutil
import stat
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cryptoluggage.__main__ as main_module
from cryptoluggage import model
from cryptoluggage.__main__ import Main
from cryptoluggage.luggage import CentralIndex, Luggage

PASSWORD = "correct horse battery staple 123"
BINARY = bytes(range(256)) * 5 + b"\x00\xff\x00"
TEXT = "line one\nsecond line - ñ\n".encode("utf-8")


class TestSecretAttachments(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-attach-test-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.lug = os.path.join(self.dir, "v.lug")
        self.bin_file = self._write("blob.bin", BINARY)
        self.txt_file = self._write("notes.txt", TEXT)
        with Luggage._create_new_for_tests(path=self.lug, passphrase=PASSWORD, format_version=2,
                                           kdf="pbkdf2", allow_pbkdf2=True) as l:
            l.secrets["site"] = model.Secret(type_or_site="site", identities=[
                model.Identity(name="alice", fields={"user": "alice", "pass": "x"}),
                model.Identity(name="bob", fields={"user": "bob", "pass": "y"})])

    def _write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    @contextlib.contextmanager
    def _main(self):
        with Luggage(path=self.lug, passphrase=PASSWORD) as l:
            yield Main(luggage=l), l

    def _run(self, main, tokens, typed=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), \
                unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                    return_value=typed) as prompt:
            result = main.dispatch_tokens(tokens)
        self.last_prompted = prompt.called
        return result, buf.getvalue()

    def _cl(self, argv, typed=None):
        buf = io.StringIO()
        with unittest.mock.patch.object(sys, "argv", ["cl", *argv]), \
                unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                    side_effect=lambda prompt="": bytearray(PASSWORD.encode())), \
                unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                    return_value=typed), \
                contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                main_module.__main__()
        return cm.exception.code, buf.getvalue()

    def _attachments(self, identity=0):
        with Luggage(path=self.lug, passphrase=PASSWORD) as l:
            return [(a.name, a.type) for a in l.secrets["site"].identities[identity].attachments]

    # --- attach ------------------------------------------------------------------------------

    def test_attach_then_cat_shows_it(self):
        with self._main() as (main, l):
            _, out = self._run(main, ["secret", "attach", "site", self.txt_file])
            self.assertIn("Attached 'notes.txt' (file,", out)
            _, cat = self._run(main, ["secret", "cat", "site"])
            self.assertIn("notes.txt", cat)
            self.assertIn("second line", cat)
        self.assertEqual(self._attachments(0), [("notes.txt", "file")])

    def test_attach_name_type_and_identity_by_number_and_name(self):
        with self._main() as (main, l):
            self._run(main, ["secret", "attach", "site", self.bin_file, "--identity", "2",
                             "--name", "k", "--type", "key"])
            self._run(main, ["secret", "attach", "site", self.txt_file, "--identity", "alice"])
            self._run(main, ["secret", "attach", "site", self.txt_file, "--identity", "bob",
                             "--name", "second"])
            self.assertEqual(l.get_secret_attachment("site", 1, "k"), BINARY)
        self.assertEqual(self._attachments(0), [("notes.txt", "file")])
        self.assertEqual(self._attachments(1), [("k", "key"), ("second", "file")])

    def test_attach_errors_are_clean_one_liners(self):
        with self._main() as (main, l):
            for tokens, text in (
                    (["secret", "attach", "nope", self.txt_file], "not found"),
                    (["secret", "attach", "site", self.txt_file, "--identity", "carol"], "no unambiguous identity"),
                    (["secret", "attach", "site", self.txt_file, "--identity", "9"], "no unambiguous identity"),
                    (["secret", "attach", "site", os.path.join(self.dir, "missing")], "is not a file")):
                result, out = self._run(main, tokens)
                self.assertIs(result, False, msg=tokens)
                self.assertIn(text, out, msg=tokens)
                self.assertNotIn("Traceback", out)
                self.assertEqual(len(out.strip().splitlines()), 1, msg=out)
        self.assertEqual(self._attachments(0), [])

    def test_duplicate_name_refused_unless_replace(self):
        with self._main() as (main, l):
            self._run(main, ["secret", "attach", "site", self.txt_file])
            result, out = self._run(main, ["secret", "attach", "site", self.bin_file, "--name", "notes.txt"])
            self.assertIs(result, False)
            self.assertIn("already has an attachment", out)
            self.assertEqual(l.get_secret_attachment("site", 0, "notes.txt"), TEXT)
            old_id = l.secrets["site"].identities[0].attachments[0].item_id
            result, out = self._run(main, ["secret", "attach", "site", self.bin_file,
                                           "--name", "notes.txt", "--replace"])
            self.assertIn("Attached", out)
            self.assertEqual(l.get_secret_attachment("site", 0, "notes.txt"), BINARY)
            index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
            self.assertNotIn(old_id, index.items)

    # --- extract -----------------------------------------------------------------------------

    def test_extract_roundtrips_bytes_with_mode_0600(self):
        old_umask = os.umask(0o022)
        self.addCleanup(os.umask, old_umask)
        with self._main() as (main, l):
            self._run(main, ["secret", "attach", "site", self.bin_file])
            self._run(main, ["secret", "attach", "site", self.txt_file])
            for attachment, expected in (("blob.bin", BINARY), ("notes.txt", TEXT), ("2", TEXT)):
                out_path = os.path.join(self.dir, "out-" + attachment)
                _, out = self._run(main, ["secret", "extract", "site", attachment, out_path])
                self.assertIn("Extracted", out)
                with open(out_path, "rb") as f:
                    self.assertEqual(f.read(), expected)
                self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)
        self.assertEqual([n for n in os.listdir(self.dir) if n.startswith(".cl-extract")], [])

    def test_extract_refuses_overwrite_without_force(self):
        existing = self._write("existing", b"precious")
        with self._main() as (main, l):
            self._run(main, ["secret", "attach", "site", self.txt_file])
            result, out = self._run(main, ["secret", "extract", "site", "notes.txt", existing])
            self.assertIs(result, False)
            self.assertIn("already exists", out)
            with open(existing, "rb") as f:
                self.assertEqual(f.read(), b"precious")
            result, out = self._run(main, ["secret", "extract", "site", "notes.txt", existing, "--force"])
            self.assertIn("Extracted", out)
            with open(existing, "rb") as f:
                self.assertEqual(f.read(), TEXT)
            self.assertEqual(stat.S_IMODE(os.stat(existing).st_mode), 0o600)
        self.assertEqual([n for n in os.listdir(self.dir) if n.startswith(".cl-extract")], [])

    def test_extract_identity_selection_and_errors(self):
        with self._main() as (main, l):
            self._run(main, ["secret", "attach", "site", self.txt_file, "--identity", "bob"])
            out_path = os.path.join(self.dir, "o")
            _, out = self._run(main, ["secret", "extract", "site", "notes.txt", out_path, "--identity", "bob"])
            self.assertIn("Extracted", out)
            os.remove(out_path)
            for tokens, text in (
                    (["secret", "extract", "site", "notes.txt", out_path], "no attachment"),  # first identity has none
                    (["secret", "extract", "site", "zzz", out_path, "--identity", "2"], "no attachment"),
                    (["secret", "extract", "site", "3", out_path, "--identity", "2"], "no attachment"),
                    (["secret", "extract", "nope", "x", out_path], "not found"),
                    (["secret", "extract", "site", "notes.txt", out_path, "--identity", "carol"], "no unambiguous identity"),
                    (["secret", "extract", "site", "notes.txt", os.path.join(self.dir, "nodir", "o"),
                      "--identity", "bob"], "Could not write")):
                result, out = self._run(main, tokens)
                self.assertIs(result, False, msg=tokens)
                self.assertIn(text, out, msg=tokens)
                self.assertNotIn("Traceback", out)
            self.assertFalse(os.path.exists(out_path))

    # --- detach ------------------------------------------------------------------------------

    def test_detach_confirmation_force_and_content_freed(self):
        with self._main() as (main, l):
            self._run(main, ["secret", "attach", "site", self.txt_file])
            self._run(main, ["secret", "attach", "site", self.bin_file])
            ids = {a.name: a.item_id for a in l.secrets["site"].identities[0].attachments}
            # a wrong confirmation changes nothing
            result, out = self._run(main, ["secret", "detach", "site", "notes.txt"], typed="no")
            self.assertTrue(self.last_prompted)
            self.assertIs(result, False)
            self.assertIn("Nothing was removed", out)
            self.assertEqual(len(l.secrets["site"].identities[0].attachments), 2)
            # right confirmation
            result, out = self._run(main, ["secret", "detach", "site", "notes.txt"], typed="1")
            self.assertIn("Removed attachment 'notes.txt'", out)
            index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
            self.assertNotIn(ids["notes.txt"], index.items)
            self.assertIn(ids["blob.bin"], index.items)
            # --force skips the prompt; attachment by number
            result, out = self._run(main, ["secret", "detach", "site", "1", "--force"])
            self.assertFalse(self.last_prompted)
            self.assertIn("Removed attachment 'blob.bin'", out)
            index = CentralIndex.read(l.db_conn.cursor(), l.master_aead, format_version=2)
            self.assertNotIn(ids["blob.bin"], index.items)
            result, out = self._run(main, ["secret", "detach", "site", "blob.bin", "--force"])
            self.assertIs(result, False)
            self.assertIn("no attachment", out)

    # --- one-shot CLI ------------------------------------------------------------------------

    def test_one_shot_cli_roundtrip(self):
        code, out = self._cl(["secret", "attach", self.lug, "site", self.bin_file, "--identity", "bob"])
        self.assertEqual(code, 0, msg=out)
        self.assertEqual(self._attachments(1), [("blob.bin", "file")])
        code, out = self._cl(["secret", "attach", self.lug, "site", self.bin_file, "--identity", "bob"])
        self.assertEqual(code, 1)
        self.assertIn("already has an attachment", out)
        code, out = self._cl(["secret", "attach", self.lug, "site", self.bin_file, "--identity", "bob", "--replace"])
        self.assertEqual(code, 0, msg=out)
        code, out = self._cl(["secret", "cat", self.lug, "site"])
        self.assertIn("blob.bin", out)
        dest = os.path.join(self.dir, "got.bin")
        code, out = self._cl(["secret", "extract", self.lug, "site", "--attachment", "blob.bin", "--output-path", dest, "--identity", "bob"])
        self.assertEqual(code, 0, msg=out)
        with open(dest, "rb") as f:
            self.assertEqual(f.read(), BINARY)
        code, out = self._cl(["secret", "extract", self.lug, "site", "--attachment", "blob.bin", "--output-path", dest, "--identity", "bob"])
        self.assertEqual(code, 1)
        self.assertIn("--force", out)
        code, out = self._cl(["secret", "extract", self.lug, "site", "--attachment", "blob.bin", "--output-path", dest, "--identity", "bob", "--force"])
        self.assertEqual(code, 0)
        code, out = self._cl(["secret", "detach", self.lug, "site", "blob.bin", "--identity", "bob"], typed="x")
        self.assertEqual(code, 1)
        self.assertEqual(self._attachments(1), [("blob.bin", "file")])
        code, out = self._cl(["secret", "detach", self.lug, "site", "blob.bin", "--identity", "bob"], typed="1")
        self.assertEqual(code, 0, msg=out)
        self.assertEqual(self._attachments(1), [])
        code, out = self._cl(["secret", "detach", self.lug, "nope", "x", "--force"])
        self.assertEqual(code, 1)
        self.assertIn("not found", out)



class TestExtractAllAttachments(TestSecretAttachments):
    """secret extract --attachments-dir DIR: every attachment of the secret, no names to give."""

    def _attach_two(self):
        with self._main() as (main, l):
            self._run(main, ["secret", "attach", "site", self.txt_file])
            self._run(main, ["secret", "attach", "site", self.bin_file, "--identity", "2"])

    def test_extracts_all_attachments_of_all_identities(self):
        self._attach_two()
        out = os.path.join(self.dir, "out")
        with self._main() as (main, l):
            result, text = self._run(main, ["secret", "extract", "site", "--attachments-dir", out])
        self.assertIsNot(result, False, msg=text)
        self.assertEqual(sorted(os.listdir(out)), ["blob.bin", "notes.txt"])
        with open(os.path.join(out, "blob.bin"), "rb") as f:
            self.assertEqual(f.read(), BINARY)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(out, "notes.txt")).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o700)

    def test_same_name_in_two_identities_gets_the_identity_number_prefix(self):
        with self._main() as (main, l):
            self._run(main, ["secret", "attach", "site", self.txt_file])
            self._run(main, ["secret", "attach", "site", self.txt_file, "--identity", "2"])
        out = os.path.join(self.dir, "out")
        with self._main() as (main, l):
            self._run(main, ["secret", "extract", "site", "--attachments-dir", out])
        self.assertEqual(sorted(os.listdir(out)), ["1_notes.txt", "2_notes.txt"])

    def test_identity_limits_the_extraction(self):
        self._attach_two()
        out = os.path.join(self.dir, "out")
        with self._main() as (main, l):
            self._run(main, ["secret", "extract", "site", "--attachments-dir", out, "--identity", "2"])
        self.assertEqual(os.listdir(out), ["blob.bin"])

    def test_existing_file_refused_without_force_and_nothing_written(self):
        self._attach_two()
        out = os.path.join(self.dir, "out")
        os.makedirs(out)
        self._write("out/notes.txt", b"mine")
        with self._main() as (main, l):
            result, text = self._run(main, ["secret", "extract", "site", "--attachments-dir", out])
        self.assertIs(result, False)
        self.assertIn("already exists", text.lower() + "already exists" if "Already exists" in text else text)
        self.assertEqual(os.listdir(out), ["notes.txt"])
        with self._main() as (main, l):
            result, text = self._run(main, ["secret", "extract", "site", "--attachments-dir", out, "--force"])
        self.assertEqual(sorted(os.listdir(out)), ["blob.bin", "notes.txt"])

    def test_dir_and_single_file_forms_do_not_mix(self):
        self._attach_two()
        with self._main() as (main, l):
            result, text = self._run(main, ["secret", "extract", "site", "notes.txt", "x",
                                            "--attachments-dir", os.path.join(self.dir, "o")])
        self.assertIs(result, False)
        self.assertIn("not both", text)

    def test_no_attachments_is_a_clear_message(self):
        with self._main() as (main, l):
            result, text = self._run(main, ["secret", "extract", "site", "--attachments-dir",
                                            os.path.join(self.dir, "o")])
        self.assertIs(result, False)
        self.assertIn("no attachments", text)

    def test_cat_does_not_dump_a_pdf(self):
        pdf = self._write("doc.pdf", b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF\n")
        with self._main() as (main, l):
            self._run(main, ["secret", "attach", "site", pdf])
            result, text = self._run(main, ["secret", "cat", "site"])
        self.assertIn("binary content not shown", text)
        self.assertNotIn("/Catalog", text)


if __name__ == "__main__":
    unittest.main()