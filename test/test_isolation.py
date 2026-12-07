"""The tests' own safety net (hardware_isolation): a regular run cannot reach the real TPM broker, the FIDO2 device nodes
or the TPM device nodes, here or in the Python processes it starts.

Written so that nothing here reaches them even if the isolation were broken in one layer: the backstop's rules are checked
as a plain function (no access is attempted), and its hook with a stand-in path."""
import errno
import glob
import importlib.util
import os
import pwd
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import isolated_env

import account_home_isolation as ahi
import hardware_isolation as hi
from cryptoluggage import tpm_keyslot
from cryptoluggage.tpmd import protocol

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEVICES = ("/dev/hidraw0", "/dev/hidraw17", "/dev/tpm0", "/dev/tpmrm0")

# What a Python process started by a test sees; prints "ok" or fails.
_CHILD_CHECK = """
import errno, glob, os, socket, sys
hi = sys.modules.get("hardware_isolation")
assert hi is not None and hi.blocking(), "the child is not isolated"
assert glob.glob("/dev/hidraw*") == []
assert not os.access("/dev/tpmrm0", os.R_OK | os.W_OK)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
assert s.connect_ex("/run/cryptoluggage-tpmd.sock") == errno.ENOENT
s.close()
from cryptoluggage.tpm_keyslot import select_backend
for name in ("CRYPTOLUGGAGE_NO_TPM", "CRYPTOLUGGAGE_TPM_BACKEND"):
    os.environ.pop(name, None)
assert select_backend() is None
print("ok")
"""


class TestNothingReachesRealHardware(unittest.TestCase):
    """Also in a run that opted in to the hardware tests: only those tests lift the isolation."""

    def setUp(self):
        self.assertTrue(hi.blocking())

    def test_the_isolated_socket_is_the_one_the_library_uses(self):
        self.assertEqual(hi.BROKER_SOCKET, protocol.SOCKET_PATH)

    def test_the_broker_socket_behaves_as_absent(self):
        for address in (protocol.SOCKET_PATH, os.fsencode(protocol.SOCKET_PATH)):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                with self.assertRaises(FileNotFoundError):
                    sock.connect(address)
                self.assertEqual(sock.connect_ex(address), errno.ENOENT)
        with self.assertRaises(tpm_keyslot.Tpm2BackendUnavailable):
            tpm_keyslot.DaemonBackend().hello()

    def test_no_tpm_backend_is_found_by_default(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("CRYPTOLUGGAGE_NO_TPM", None)
            os.environ.pop("CRYPTOLUGGAGE_TPM_BACKEND", None)
            self.assertIsNone(tpm_keyslot.select_backend())

    def test_no_device_node_is_listed_or_accessible(self):
        self.assertEqual(glob.glob("/dev/hidraw*"), [])
        self.assertEqual(glob.glob("/dev/tpm*"), [])
        for path in _DEVICES:
            self.assertFalse(os.access(path, os.R_OK | os.W_OK), path)

    @unittest.skipUnless(importlib.util.find_spec("fido2"), "python-fido2 is not installed")
    def test_fido2_enumeration_finds_no_key(self):
        from fido2.hid import CtapHidDevice
        self.assertEqual(list(CtapHidDevice.list_devices()), [])

    def test_ordinary_files_and_sockets_are_untouched(self):
        self.assertTrue(os.access(__file__, os.R_OK))
        self.assertIn(__file__, glob.glob(os.path.join(os.path.dirname(__file__), "test_isolation*")))
        with tempfile.TemporaryDirectory() as directory:
            address = os.path.join(directory, "cryptoluggage-tpmd.sock")      # a test's own broker
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, \
                    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                listener.bind(address)
                listener.listen(1)
                client.connect(address)

    def test_backstop_rules(self):
        """The audit hook's decisions, asked directly: nothing is opened, connected or run."""
        refused = [("open", (path, "rb", 0)) for path in _DEVICES]
        refused += [("open", (os.fsencode("/dev/hidraw0"), None, 0)), ("open", ("/dev/../dev/tpmrm0", "r", 0)),
                    ("socket.connect", (None, protocol.SOCKET_PATH)),
                    ("subprocess.Popen", ("/usr/bin/tpm2_unseal", ["/usr/bin/tpm2_unseal"], None, None)),
                    ("subprocess.Popen", ("tpm2_getcap", ["tpm2_getcap"], None, None)),
                    ("os.exec", ("/usr/bin/tpm2_unseal", [], None)),
                    ("os.posix_spawn", ("/bin/tpm2", [], None))]
        for event, args in refused:
            with self.subTest(event=event, args=args):
                self.assertIsNotNone(hi.forbidden(event, args))
        fake_tool = os.path.join(_REPO, "test", "fake_tpm2", "tpm2_unseal")
        permitted = [("open", ("/dev/null", "rb", 0)), ("open", ("/dev/urandom", "rb", 0)), ("open", (7, "rb", 0)),
                     ("open", (__file__, "r", 0)), ("socket.connect", (None, ("127.0.0.1", 1))),
                     ("socket.connect", (None, "/tmp/tpmd.sock")), ("socket.connect", (None, b"\0abstract")),
                     ("subprocess.Popen", (fake_tool, [fake_tool], None, None)),
                     ("subprocess.Popen", (sys.executable, [sys.executable, "-V"], None, None))]
        for event, args in permitted:
            with self.subTest(event=event, args=args):
                self.assertIsNone(hi.forbidden(event, args))

    def test_backstop_hook_refuses_an_open(self):
        with tempfile.NamedTemporaryFile() as stand_in:
            hi.extra_forbidden.add(stand_in.name)
            self.addCleanup(hi.extra_forbidden.discard, stand_in.name)
            with self.assertRaises(hi.RealHardwareBlocked):
                open(stand_in.name, "rb")
            with self.assertRaises(hi.RealHardwareBlocked):
                os.open(stand_in.name, os.O_RDONLY)

    @unittest.skipIf(hi.opted_in(), "this run opted in to the real-hardware tests")
    def test_without_the_opt_in_nothing_lifts_it(self):
        with isolated_env.real_hardware() as lifted:
            self.assertFalse(lifted)
            self.assertTrue(hi.blocking())

    def test_python_processes_started_by_the_tests_are_isolated(self):
        for label, env in (("inherited environment", dict(os.environ)),
                           ("own PYTHONPATH", dict(os.environ, PYTHONPATH=isolated_env.child_pythonpath(_REPO)))):
            with self.subTest(label):
                done = subprocess.run([sys.executable, "-c", _CHILD_CHECK], env=env, cwd=_REPO,
                                      capture_output=True, text=True, timeout=60)
                self.assertEqual((done.returncode, done.stdout.strip()), (0, "ok"), done.stderr)

    def test_a_child_still_runs_the_sitecustomize_this_one_hides(self):
        with tempfile.TemporaryDirectory() as directory:
            with open(os.path.join(directory, "sitecustomize.py"), "w") as f:
                f.write("import sys\nsys.cl_test_shadowed = True\n")
            env = dict(os.environ, PYTHONPATH=isolated_env.child_pythonpath(directory))
            done = subprocess.run(
                [sys.executable, "-c", "import sys; print(sys.cl_test_shadowed, "
                                       "sys.modules['hardware_isolation'].blocking())"],
                env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(done.stdout.strip(), "True True", done.stderr)


# What a Python process started by a test does with a stand-in for the forbidden folder; prints "ok" or fails.
_CHILD_FOLDER_CHECK = """
import os, pwd, sys
isolation = sys.modules["account_home_isolation"]
assert isolation.real_folder and os.path.isabs(isolation.real_folder)
home = pwd.getpwuid(os.getuid()).pw_dir
assert os.path.join(home, ".config", "cryptoluggage") != isolation.real_folder, "the child has the real account home"
isolation.extra_forbidden.add(sys.argv[1])
try:
    os.stat(os.path.join(sys.argv[1], "x"))
except isolation.RealUserFolderTouched:
    print("ok")
"""


class TestNothingReachesTheRealUserFolder(unittest.TestCase):
    """The web UI luggage of `cl gui` has its place under the account's home directory, which no environment variable
    moves: account_home_isolation redirects it and refuses the real folder. The refusal is checked with a stand-in
    directory: the real one is not named in any access."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = directory.name
        self.folder = os.path.join(self.dir, "stand-in")
        os.mkdir(self.folder)
        with open(os.path.join(self.folder, "x"), "w"):
            pass
        ahi.extra_forbidden.add(self.folder)
        self.addCleanup(ahi.extra_forbidden.discard, self.folder)

    def test_the_account_home_the_tests_see_is_not_the_real_one(self):
        home = pwd.getpwuid(os.getuid()).pw_dir
        self.assertEqual(home, os.environ[ahi.VARIABLE])
        self.assertTrue(ahi.real_folder.endswith(os.path.join(".config", "cryptoluggage")))
        self.assertNotEqual(os.path.join(home, ".config", "cryptoluggage"), ahi.real_folder)

    def test_every_way_of_reaching_into_a_forbidden_folder_is_refused(self):
        inside = os.path.join(self.folder, "x")
        outside = os.path.join(self.dir, "other")
        for name, attempt in (("open", lambda: open(inside)), ("os.open", lambda: os.open(inside, os.O_RDONLY)),
                              ("stat", lambda: os.stat(inside)), ("lstat", lambda: os.lstat(self.folder)),
                              ("listdir", lambda: os.listdir(self.folder)),
                              ("scandir", lambda: os.scandir(self.folder)),
                              ("mkdir", lambda: os.mkdir(os.path.join(self.folder, "new"))),
                              ("remove", lambda: os.remove(inside)),
                              ("rename out", lambda: os.rename(inside, outside)),
                              ("replace into", lambda: os.replace(__file__ + ".none", inside)),
                              ("chmod", lambda: os.chmod(inside, 0o600)),
                              ("sqlite", lambda: sqlite3.connect(inside)),
                              ("sqlite URI", lambda: sqlite3.connect(f"file:{inside}?mode=ro", uri=True))):
            with self.subTest(name), self.assertRaises(ahi.RealUserFolderTouched):
                attempt()
        ahi.extra_forbidden.discard(self.folder)
        self.assertEqual(os.listdir(self.folder), ["x"])

    def test_what_is_beside_it_is_not_refused(self):
        neighbour = self.folder + "-not"
        os.mkdir(neighbour)
        self.assertEqual(os.listdir(neighbour), [])

    def test_python_processes_started_by_the_tests_refuse_it_too(self):
        done = subprocess.run([sys.executable, "-c", _CHILD_FOLDER_CHECK, self.folder], env=dict(os.environ),
                              cwd=_REPO, capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "ok"), done.stderr)


class TestOptIn(unittest.TestCase):
    """Only the decision is checked: no hardware is looked at while the isolation is lifted."""

    def test_the_opt_in_lifts_it_for_the_block_only(self):
        was_blocking = hi.blocking()
        with mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_HW_TESTS": "1"}):
            with isolated_env.real_hardware() as lifted:
                self.assertTrue(lifted)
                self.assertFalse(hi.blocking())
                self.assertIsNone(hi.forbidden("open", ("/dev/tpmrm0", "rb", 0)))
        self.assertEqual(hi.blocking(), was_blocking)

    def test_the_sudo_opt_in_needs_root(self):
        with mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_SUDO_TESTS": "1", "CRYPTOLUGGAGE_HW_TESTS": "0"}):
            for euid, expected in ((1000, False), (0, True)):
                with mock.patch("os.geteuid", return_value=euid):
                    self.assertEqual(hi.opted_in(), expected)


if __name__ == "__main__":
    unittest.main()
