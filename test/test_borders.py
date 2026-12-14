"""Box drawing on an output whose encoding cannot hold it."""
import io
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

from cryptoluggage import hostos

BOX = "\u256d\u2500\u252c\u256e\u2502x\u2502\u2550\u2551\u2570\u2534\u256f"


class TestFallbackCharacters(unittest.TestCase):
    def test_plain_characters_where_the_encoding_has_no_box_drawing(self):
        self.assertEqual(hostos.fit_borders(BOX, "cp1252"), "+-++|x|=|+++")

    def test_square_corners_where_only_the_rounded_ones_are_missing(self):
        self.assertEqual(hostos.fit_borders("\u256d\u2500\u256e\u2570\u256f", "cp437"), "\u250c\u2500\u2510\u2514\u2518")

    def test_utf8_is_left_as_it_is(self):
        self.assertEqual(hostos.fit_borders(BOX, "utf-8"), BOX)


class TestStreams(unittest.TestCase):
    def stream(self, encoding, windows=False):
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding=encoding, errors="strict", write_through=True)
        with unittest.mock.patch.object(hostos, "is_windows", return_value=windows), \
                unittest.mock.patch.object(sys, "stdout", stream), unittest.mock.patch.object(sys, "stderr", stream):
            hostos.prepare_console()
            hostos.prepare_console()                       # twice must be harmless
        return stream, raw

    def test_borders_fall_back_and_nothing_else_is_altered_outside_windows(self):
        stream, raw = self.stream("latin-1")
        stream.write("\u2502 caf\u00e9 \u2502")
        self.assertEqual(raw.getvalue(), b"| caf\xe9 |")
        with self.assertRaises(UnicodeEncodeError):
            stream.write("\u2502\u20ac")                    # not a border: refused, as before

    def test_on_windows_the_rest_is_replaced(self):
        stream, raw = self.stream("cp1252", windows=True)
        stream.write("\u2502\u2318\u2502")
        self.assertEqual(raw.getvalue(), b"|?|")

    def test_a_utf8_stream_is_not_touched_outside_windows(self):
        self.assertEqual(self.stream("utf-8")[0].errors, "strict")


class TestTheProgram(unittest.TestCase):
    def test_boxes_are_drawn_with_plain_characters_in_a_legacy_encoding(self):
        repository = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, HOME=home, USERPROFILE=home, PYTHONIOENCODING="latin-1", PYTHONUTF8="0",
                       CRYPTOLUGGAGE_NO_TRAY="1", PYTHONPATH=repository)
            result = subprocess.run([sys.executable, "-m", "cryptoluggage", "info"], env=env, capture_output=True, cwd=home)
        out = result.stdout.decode("latin-1")
        self.assertEqual(result.returncode, 0, out + result.stderr.decode("latin-1"))
        self.assertIn("System info", out)
        self.assertRegex(out, r"(?m)^\+-{20}")                # the top of a box
        self.assertNotIn("??", out)                          # no border and no padlock turned into question marks


if __name__ == "__main__":
    unittest.main()
