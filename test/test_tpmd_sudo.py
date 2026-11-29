"""Root-only, opt-in tests of the REAL installation, status and removal of cryptoluggage-tpmd.

These touch the running system (systemd units, /usr/local/lib, /etc/sysusers.d, the daemon's
socket), so they never run in a regular test run: they are skipped unless BOTH hold
  - the process is root (euid 0), and
  - CRYPTOLUGGAGE_SUDO_TESTS=1 is set.
Run them yourself with (from the repository root):

    sudo CRYPTOLUGGAGE_SUDO_TESTS=1 $(command -v python3) -m pytest -v test/test_tpmd_sudo.py

(sudo sets SUDO_USER itself; it names the account the install script adds to the
cryptoluggage-tpm group.) If the daemon was installed when the tests started, it is installed
again when they finish; if it was not, it is removed again. Users and groups are never removed
(that is the installer's documented behaviour), so a first run leaves the system user and group
behind.

Nothing here is run by agents: the project rules forbid them from running sudo.
"""

import os
import pwd
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import isolated_env  # noqa: E402

from cryptoluggage.tpmd import units, protocol

ENABLED = os.geteuid() == 0 and os.environ.get("CRYPTOLUGGAGE_SUDO_TESTS") == "1"
SKIP_REASON = ("root-only daemon installation tests skipped - run them explicitly with: "
               "sudo CRYPTOLUGGAGE_SUDO_TESTS=1 $(command -v python3) -m pytest -v test/test_tpmd_sudo.py")

_UNIT_FILES = ("/etc/systemd/system/cryptoluggage-tpmd.service",
               "/etc/systemd/system/cryptoluggage-tpmd.socket",
               "/etc/sysusers.d/cryptoluggage-tpmd.conf")


def _installed() -> bool:
    return all(os.path.exists(p) for p in _UNIT_FILES) and os.path.isdir(units.INSTALL_DIR)


def _run_script_via_bootstrap(script: str) -> subprocess.CompletedProcess:
    """Runs `script` through the real bootstrap (write, hash-verify, execute), minus the
    leading sudo: this process is already root."""
    argv = units.build_root_bootstrap(script)
    assert argv[0] == "/usr/bin/sudo"
    return subprocess.run(argv[1:], input=script.encode("utf-8"), capture_output=True,
                          timeout=120)


def _systemctl(*args) -> subprocess.CompletedProcess:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=60)


@unittest.skipUnless(ENABLED, SKIP_REASON)
class TestRealDaemonLifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The other tests are kept off the real broker (isolated_env); these are here to use it.
        hardware = isolated_env.real_hardware()
        hardware.__enter__()
        cls.addClassCleanup(hardware.__exit__, None, None, None)
        cls.user = os.environ.get("SUDO_USER", "")
        if not cls.user or cls.user == "root":
            raise unittest.SkipTest("SUDO_USER must name the (non-root) account to enrol")
        pwd.getpwnam(cls.user)
        cls.group = units.device_group_name()
        cls.was_installed = _installed()
        cls.install_script = units.build_install_script(cls.user, cls.group)
        cls.uninstall_script = units.build_uninstall_script()

    @classmethod
    def tearDownClass(cls):
        script = cls.install_script if cls.was_installed else cls.uninstall_script
        _run_script_via_bootstrap(script)

    def _install(self):
        result = _run_script_via_bootstrap(self.install_script)
        self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))

    def _uninstall(self):
        result = _run_script_via_bootstrap(self.uninstall_script)
        self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))

    def test_uninstall_removes_the_service_but_not_users_or_groups(self):
        self._install()
        self._uninstall()
        for path in _UNIT_FILES:
            self.assertFalse(os.path.exists(path), path)
        self.assertFalse(os.path.exists(units.INSTALL_DIR))
        self.assertFalse(os.path.exists(protocol.SOCKET_PATH))
        self.assertNotEqual("active", _systemctl("is-active", "cryptoluggage-tpmd.socket").stdout.strip())
        # documented: users and groups (and so enrolled keyslots) are left alone
        pwd.getpwnam(units.DAEMON_USER)
        import grp
        grp.getgrnam(units.CLIENT_GROUP)

    def test_install_creates_files_users_and_an_active_socket(self):
        self._uninstall()
        self._install()
        for path in _UNIT_FILES:
            self.assertTrue(os.path.isfile(path), path)
        for name in ("tpmd.py", "protocol.py", "tpm_ops.py"):
            path = os.path.join(units.INSTALL_DIR, name)
            self.assertTrue(os.path.isfile(path), path)
            self.assertEqual(0, os.stat(path).st_uid, f"{path} must be root-owned")
            self.assertEqual(0, os.stat(path).st_mode & 0o022, f"{path} must not be group/world writable")
        import grp
        self.assertIn(self.user, grp.getgrnam(units.CLIENT_GROUP).gr_mem)
        # The daemon gets the device group through the unit's SupplementaryGroups=, not by
        # being a member of it, so group membership is checked on the unit, not in /etc/group.
        with open("/etc/systemd/system/cryptoluggage-tpmd.service") as unit_file:
            self.assertIn(f"SupplementaryGroups={self.group}", unit_file.read())
        self.assertNotIn(units.DAEMON_USER, grp.getgrnam(self.group).gr_mem)
        self.assertNotIn(self.user, grp.getgrnam(self.group).gr_mem,
                         "the invoking user must join the client group, never the device's")
        self.assertEqual("active", _systemctl("is-active", "cryptoluggage-tpmd.socket").stdout.strip())
        st = os.stat(protocol.SOCKET_PATH)
        self.assertEqual(units.CLIENT_GROUP, grp.getgrgid(st.st_gid).gr_name)
        self.assertEqual(0o660, st.st_mode & 0o777)

    def test_install_is_idempotent(self):
        self._install()
        self._install()
        self.assertEqual("active", _systemctl("is-active", "cryptoluggage-tpmd.socket").stdout.strip())

    def test_status_reports_absence_after_uninstall_and_a_working_daemon_after_install(self):
        from cryptoluggage.__main__ import _tpm_status_report
        env_backup = dict(os.environ)
        try:
            os.environ.pop("CRYPTOLUGGAGE_NO_TPM", None)
            os.environ["CRYPTOLUGGAGE_TPM_BACKEND"] = "daemon"
            self._uninstall()
            report = _tpm_status_report()
            # The forced "daemon" backend is still selected with no socket, so an absent
            # service shows up as a failed hello(), never as a working daemon.
            self.assertIn("hello() failed", report)
            self.assertNotIn("TPM reachable: True", report)
            self._install()
            report = _tpm_status_report()
            self.assertIn("backend=daemon", report)
            self.assertIn("TPM reachable: True", report)
            self.assertIn("Daemon version", report)
        finally:
            os.environ.clear()
            os.environ.update(env_backup)

    def test_the_daemon_answers_a_hello_and_has_no_administrative_surface(self):
        self._install()
        from cryptoluggage.tpm_keyslot import DaemonBackend
        hello = DaemonBackend().hello()
        self.assertTrue(hello["tpm_reachable"])
        self.assertEqual([1], hello["protocol_versions"])
        self.assertFalse(hello["param_encryption"])

    def test_tampering_with_the_script_is_refused_by_the_bootstrap(self):
        self._uninstall()
        argv = units.build_root_bootstrap(self.install_script)
        tampered = (self.install_script + "\ntouch /etc/cryptoluggage-tamper-marker\n").encode()
        result = subprocess.run(argv[1:], input=tampered, capture_output=True, timeout=60)
        self.assertNotEqual(0, result.returncode)
        self.assertFalse(os.path.exists("/etc/cryptoluggage-tamper-marker"))
        self.assertFalse(_installed())


if __name__ == "__main__":
    unittest.main()
