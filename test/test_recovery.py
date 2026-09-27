"""Recovery codes and the printable recovery sheet (`key add-recovery`)."""

import atexit
import contextlib
import io
import os
import re
import shutil
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_ANCHORS = tempfile.mkdtemp(prefix="cryptoluggage-recovery-test-")
os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = _ANCHORS
os.environ["CRYPTOLUGGAGE_NO_UPDATE_CHECK"] = "1"
atexit.register(shutil.rmtree, _ANCHORS, True)

from cryptoluggage import Luggage, recovery, recovery_pdf
from cryptoluggage.__main__ import Main, _open_luggage_or_exit

try:
    import pypdf
except ImportError:  # pragma: no cover
    pypdf = None

needs_pdf = unittest.skipUnless(recovery_pdf.pdf_available() and pypdf is not None,
                                "needs fpdf2 and pypdf (pip install 'cryptoluggage[test]')")


class TestRecoveryCode(unittest.TestCase):
    def test_generated_codes_are_32_alphabet_characters_and_differ(self):
        codes = {recovery.generate() for _ in range(200)}
        self.assertEqual(200, len(codes))
        for code in codes:
            self.assertEqual(32, len(code))
            self.assertTrue(set(code) <= set(recovery.ALPHABET))

    def test_alphabet_has_no_confusable_characters_and_32_symbols(self):
        self.assertEqual(32, len(set(recovery.ALPHABET)))
        for ch in "ILOU":
            self.assertNotIn(ch, recovery.ALPHABET)

    def test_format_groups_of_four(self):
        code = recovery.generate()
        shown = recovery.format_code(code)
        self.assertEqual(8, len(shown.split("-")))
        self.assertEqual(code, shown.replace("-", ""))

    def test_check_group_is_deterministic_and_depends_on_the_code(self):
        code = recovery.generate()
        self.assertEqual(recovery.check_group(code), recovery.check_group(code))
        self.assertEqual(4, len(recovery.check_group(code)))
        checks = {recovery.check_group(recovery.generate()) for _ in range(50)}
        self.assertGreater(len(checks), 40)

    def test_parse_accepts_the_printed_form_with_and_without_the_check_group(self):
        code = recovery.generate()
        printed = recovery.format_code(code)
        self.assertEqual((code, "no-check"), recovery.parse_entered(printed))
        self.assertEqual((code, "no-check"), recovery.parse_entered(printed.lower()))
        full = printed + "  " + recovery.check_group(code)
        self.assertEqual((code, "ok"), recovery.parse_entered(full))
        self.assertEqual((code, "ok"), recovery.parse_entered(full.lower().replace("-", " ")))

    def test_parse_maps_confusable_letters(self):
        code = "0" * 31 + "1"
        self.assertEqual((code, "no-check"), recovery.parse_entered("O" * 31 + "L"))
        self.assertEqual((code, "no-check"), recovery.parse_entered("o" * 31 + "i"))

    def test_parse_detects_a_typo_through_the_check_group(self):
        code = recovery.generate()
        wrong = ("0" if code[0] != "0" else "1") + code[1:]
        self.assertEqual((None, "typo"),
                         recovery.parse_entered(wrong + recovery.check_group(code)))

    def test_parse_rejects_things_that_are_not_codes(self):
        for text in ("", "hunter2", "correct horse battery staple", "U" * 32, "!" * 32,
                     "A" * 31, "A" * 37):
            self.assertEqual((None, "no"), recovery.parse_entered(text), msg=text)


@needs_pdf
class TestRecoveryPdf(unittest.TestCase):
    @staticmethod
    def _text(data, password=None):
        reader = pypdf.PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            assert reader.decrypt(password)
        return reader.pages[0].extract_text()

    def test_plain_pdf_carries_the_code_the_risk_text_and_the_key_id(self):
        code = recovery.generate()
        data = recovery_pdf.build(code, "my.lug", "spare", "ab" * 16)
        self.assertTrue(data.startswith(b"%PDF-"))
        self.assertNotIn(b"/Encrypt", data)
        text = self._text(data)
        flat = re.sub(r"[\s-]", "", text)
        for group in recovery.groups(code):
            self.assertIn(group, flat)
        self.assertIn(recovery.check_group(code), text)
        self.assertIn("Whoever holds this sheet", re.sub(r"\s+", " ", text))
        self.assertIn("ab" * 16, text)
        self.assertIn("my.lug", text)

    def test_encrypted_pdf_uses_aes256_and_needs_the_password(self):
        code = recovery.generate()
        data = recovery_pdf.build(code, "my.lug", "spare", "cd" * 16,
                                  pdf_password="s3cret-pdf-pass")
        self.assertIn(b"/Encrypt", data)
        self.assertNotIn(b"s3cret-pdf-pass", data)
        reader = pypdf.PdfReader(io.BytesIO(data))
        self.assertTrue(reader.is_encrypted)
        encrypt = reader.trailer["/Encrypt"]
        self.assertEqual(5, encrypt["/V"])       # AES-256 (PDF 2.0)
        self.assertEqual(6, encrypt["/R"])       # the revision 6 standard security handler
        self.assertEqual(0, reader.decrypt("wrong password"))
        self.assertNotEqual(0, reader.decrypt("s3cret-pdf-pass"))
        flat = re.sub(r"[\s-]", "", reader.pages[0].extract_text())
        self.assertIn(code[:4], flat)
        self.assertNotIn(code[:16].encode(), data, "the code must not appear in the clear")

    def test_encrypted_pdf_still_allows_printing(self):
        data = recovery_pdf.build(recovery.generate(), "my.lug", "spare", "ef" * 16,
                                  pdf_password="s3cret-pdf-pass")
        reader = pypdf.PdfReader(io.BytesIO(data))
        reader.decrypt("s3cret-pdf-pass")
        self.assertTrue(int(reader.trailer["/Encrypt"]["/P"]) & 4)

    def test_missing_fpdf2_gives_a_clear_error(self):
        with unittest.mock.patch.dict(sys.modules, {"fpdf": None}):
            self.assertFalse(recovery_pdf.pdf_available())
            with self.assertRaises(recovery_pdf.PdfNotAvailable):
                recovery_pdf.build(recovery.generate(), "my.lug", "spare", "00" * 16)


@needs_pdf
class TestAddRecoveryCommand(unittest.TestCase):
    PASSWORD = "correct horse battery staple 42"

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cryptoluggage-recovery-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "vault.lug")
        Luggage.create_new(path=self.path, passphrase=bytearray(self.PASSWORD.encode()),
                           format_version=2, kdf="pbkdf2", allow_pbkdf2=True,
                           key_label="password").close()
        self.pdf = os.path.join(self.dir, "sheet.pdf")

    @contextlib.contextmanager
    def _main(self):
        with Luggage(path=self.path, passphrase=bytearray(self.PASSWORD.encode())) as lug:
            yield Main(luggage=lug), lug

    def _run(self, main, answers, passphrases=(), **kwargs):
        out = io.StringIO()
        with unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                 side_effect=list(answers)), \
                unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                    side_effect=[bytearray(p.encode()) for p in passphrases]), \
                contextlib.redirect_stdout(out):
            result = main.add_recovery(**kwargs)
        return result, out.getvalue()

    def _code_from(self, pdf_path, password=None):
        reader = pypdf.PdfReader(pdf_path)
        if reader.is_encrypted:
            self.assertNotEqual(0, reader.decrypt(password))
        text = reader.pages[0].extract_text()
        lines = [ln for ln in text.splitlines() if re.fullmatch(r"(?:[0-9A-Z]{4}\s+){3}[0-9A-Z]{4}", ln.strip())]
        self.assertEqual(2, len(lines), text)
        return "".join("".join(ln.split()) for ln in lines)

    CONFIRM = "I UNDERSTAND THIS PAGE OPENS THIS LUGGAGE"

    def test_enrolls_a_slot_writes_the_pdf_and_the_printed_code_opens_the_luggage(self):
        with self._main() as (main, lug):
            ok, printed = self._run(main, ["n", self.CONFIRM], output=self.pdf, label="paper")
            self.assertTrue(ok, printed)
            slots = lug.list_keyslots()
            self.assertEqual(["paper", "password"], sorted(s["label"] for s in slots))
        code = self._code_from(self.pdf)
        self.assertNotIn(code, printed, "the code must never reach the terminal")
        self.assertEqual(0o600, os.stat(self.pdf).st_mode & 0o777)
        with Luggage(path=self.path, passphrase=bytearray(code.encode())) as lug:
            self.assertEqual("passphrase", lug._unlocked_slot_type)
        with Luggage(path=self.path, passphrase=bytearray(self.PASSWORD.encode())):
            pass

    def test_password_protected_pdf(self):
        with self._main() as (main, lug):
            ok, printed = self._run(main, ["y", self.CONFIRM],
                                    passphrases=("pdf-pass-Zq81!x", "pdf-pass-Zq81!x"),
                                    output=self.pdf, label="paper")
            self.assertTrue(ok, printed)
            self.assertIn("password-protected", printed)
        self.assertTrue(pypdf.PdfReader(self.pdf).is_encrypted)
        code = self._code_from(self.pdf, "pdf-pass-Zq81!x")
        with Luggage(path=self.path, passphrase=bytearray(code.encode())):
            pass

    def test_mismatched_pdf_passwords_enroll_nothing(self):
        with self._main() as (main, lug):
            ok, _ = self._run(main, ["y", self.CONFIRM], passphrases=("one-one-1", "two-two-2"),
                              output=self.pdf, label="paper")
            self.assertFalse(ok)
            self.assertEqual(1, len(lug.list_keyslots()))
        self.assertFalse(os.path.exists(self.pdf))

    def test_wrong_confirmation_enrolls_nothing(self):
        with self._main() as (main, lug):
            ok, _ = self._run(main, ["n", "yes"], output=self.pdf, label="paper")
            self.assertFalse(ok)
            self.assertEqual(1, len(lug.list_keyslots()))
        self.assertFalse(os.path.exists(self.pdf))

    def test_never_overwrites_an_existing_file(self):
        with open(self.pdf, "wb") as f:
            f.write(b"precious")
        with self._main() as (main, lug):
            ok, printed = self._run(main, [], output=self.pdf, label="paper")
            self.assertFalse(ok)
            self.assertIn("never overwritten", printed)
            self.assertEqual(1, len(lug.list_keyslots()))
        with open(self.pdf, "rb") as f:
            self.assertEqual(b"precious", f.read())

    def test_a_failure_writing_the_pdf_takes_the_keyslot_back(self):
        with self._main() as (main, lug):
            with unittest.mock.patch.object(recovery_pdf, "build",
                                            side_effect=RuntimeError("boom")):
                ok, printed = self._run(main, ["n", self.CONFIRM], output=self.pdf,
                                        label="paper")
            self.assertFalse(ok)
            self.assertIn("keyslot was removed", printed)
            self.assertEqual(["password"], [s["label"] for s in lug.list_keyslots()])
        self.assertFalse(os.path.exists(self.pdf))

    def test_without_fpdf2_nothing_is_enrolled(self):
        with self._main() as (main, lug):
            with unittest.mock.patch.object(recovery_pdf, "pdf_available", return_value=False):
                ok, printed = self._run(main, [], output=self.pdf, label="paper")
            self.assertFalse(ok)
            self.assertIn("pip install", printed)
            self.assertEqual(1, len(lug.list_keyslots()))

    def test_label_defaults_to_recovery(self):
        with self._main() as (main, lug):
            ok, _ = self._run(main, ["", "n", self.CONFIRM], output=self.pdf)
            self.assertTrue(ok)
            self.assertIn("recovery", [s["label"] for s in lug.list_keyslots()])

    def test_the_recovery_key_is_removable_like_a_passphrase_key(self):
        with self._main() as (main, lug):
            self._run(main, ["n", self.CONFIRM], output=self.pdf, label="paper")
            slot = [s for s in lug.list_keyslots() if s["label"] == "paper"][0]
            lug.revoke_keyslot(slot["slot_id"])
        code = self._code_from(self.pdf)
        with self.assertRaises(Exception):
            Luggage(path=self.path, passphrase=bytearray(code.encode()))

    def test_open_accepts_the_code_as_printed(self):
        with self._main() as (main, lug):
            self._run(main, ["n", self.CONFIRM], output=self.pdf, label="paper")
        code = self._code_from(self.pdf)
        typed = recovery.format_code(code).lower() + " " + recovery.check_group(code).lower()
        with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                 return_value=bytearray(typed.encode())), \
                contextlib.redirect_stdout(io.StringIO()):
            lug = _open_luggage_or_exit(self.path, no_fido2=True, no_tpm=True)
        try:
            self.assertEqual("passphrase", lug._unlocked_slot_type)
        finally:
            lug.close()

    def test_open_reports_a_typo_in_a_typed_code(self):
        with self._main() as (main, lug):
            self._run(main, ["n", self.CONFIRM], output=self.pdf, label="paper")
        code = self._code_from(self.pdf)
        wrong = ("0" if code[0] != "0" else "1") + code[1:] + recovery.check_group(code)
        out = io.StringIO()
        with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                 return_value=bytearray(wrong.encode())), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            _open_luggage_or_exit(self.path, no_fido2=True, no_tpm=True)
        self.assertIn("typo", out.getvalue())


if __name__ == "__main__":
    unittest.main()
