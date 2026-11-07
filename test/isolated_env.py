"""Imported first by every test module: keeps the tests off the developer's real per-user directory.

Without it, any test that creates or opens a Luggage writes a rollback-detector record (and a TPM slot file) into
~/.config/cryptoluggage, one per throw-away luggage; a few test runs leave hundreds of 20 KB files there. This points
CRYPTOLUGGAGE_ANCHOR_DIR at a temporary directory that is removed when the process exits, unless the caller already
set one (test_hardening and others set their own per-test directories)."""
import atexit
import os
import shutil
import tempfile

if not os.environ.get("CRYPTOLUGGAGE_ANCHOR_DIR"):
    _DIR = tempfile.mkdtemp(prefix="cl-test-anchor-")
    os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = _DIR
    atexit.register(shutil.rmtree, _DIR, True)
