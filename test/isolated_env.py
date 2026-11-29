"""Imported first by every test module: keeps the tests off the developer's real per-user directory and off this
machine's real security hardware.

Without the first, any test that creates or opens a Luggage writes a rollback-detector record (and a TPM slot file) into
~/.config/cryptoluggage, one per throw-away luggage; a few test runs leave hundreds of 20 KB files there. This points
CRYPTOLUGGAGE_ANCHOR_DIR at a temporary directory that is removed when the process exits, unless the caller already
set one (test_hardening and others set their own per-test directories).

Without the second, a regular run talks to an installed cryptoluggage-tpmd and opens the HID devices, a plugged-in
security key among them. See hardware_isolation; PYTHONPATH carries it into the Python processes the tests start. A
test that gives such a process its own PYTHONPATH must build it with child_pythonpath().

Without the third, the web UI luggage of `cl gui` and the records about it, whose place (cryptoluggage/gui_place.py)
follows the account's home directory in the password database and no environment variable, would be the developer's real
ones. See account_home_isolation, which also refuses any access to the real folder."""
import atexit
import os
import shutil
import tempfile

import account_home_isolation
import hardware_isolation
from hardware_isolation import real_hardware  # noqa: F401  (for the opt-in hardware tests)

_CHILD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "child_isolation")


def child_pythonpath(*entries: str) -> str:
    """A PYTHONPATH with `entries` for a Python process started by a test, keeping it off the real hardware."""
    return os.pathsep.join([_CHILD_DIR, *[entry for entry in entries if entry and entry != _CHILD_DIR]])


if not os.environ.get("CRYPTOLUGGAGE_ANCHOR_DIR"):
    _DIR = tempfile.mkdtemp(prefix="cl-test-anchor-")
    os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = _DIR
    atexit.register(shutil.rmtree, _DIR, True)

if not os.environ.get(account_home_isolation.VARIABLE):
    _ACCOUNT_HOME = tempfile.mkdtemp(prefix="cl-test-account-home-")
    os.environ[account_home_isolation.VARIABLE] = _ACCOUNT_HOME
    atexit.register(shutil.rmtree, _ACCOUNT_HOME, True)

if not os.environ.get(account_home_isolation.REFUSED_LOG_VARIABLE):
    _handle, _REFUSED_LOG = tempfile.mkstemp(prefix="cl-test-refused-", suffix=".log")
    os.close(_handle)
    os.environ[account_home_isolation.REFUSED_LOG_VARIABLE] = _REFUSED_LOG
    atexit.register(lambda path=_REFUSED_LOG: os.path.exists(path) and os.remove(path))

account_home_isolation.install()
hardware_isolation.install()
os.environ["PYTHONPATH"] = child_pythonpath(*os.environ.get("PYTHONPATH", "").split(os.pathsep))
