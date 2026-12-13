"""What `cl open` says when a file is missing: the Luggage, or something it needs to open it."""
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
import unittest.mock

import isolated_env  # noqa: F401

import cryptoluggage
from cryptoluggage import __main__ as cli


class TestOpenMissingFiles(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cl-open-errors-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "l.lug")

    def open_with(self, missing: str) -> str:
        """`cl open` of self.path, with the opening itself failing for lack of the file `missing`."""
        out = io.StringIO()
        error = FileNotFoundError(2, "No such file or directory", missing)
        with unittest.mock.patch.object(sys, "argv", ["cl", "open", self.path]), \
                unittest.mock.patch.object(cryptoluggage, "Luggage", side_effect=error), \
                unittest.mock.patch.object(cli, "getpass_bytes", return_value=b"irrelevant"), \
                unittest.mock.patch.object(cli, "_print_system_banner"), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.__main__()
        return out.getvalue()

    def test_a_missing_luggage_is_said_to_not_exist(self):
        self.assertIn("does not exist", self.open_with(self.path))

    def test_another_missing_file_is_named(self):
        with open(self.path, "wb"):
            pass
        said = self.open_with("/somewhere/public_suffix_list.dat")
        self.assertNotIn("does not exist", said)
        self.assertIn("public_suffix_list.dat", said)


if __name__ == "__main__":
    unittest.main()
