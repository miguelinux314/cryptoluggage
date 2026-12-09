#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests for the TPM keyslot (ROADMAP.md Workstream D) and its access-broker
daemon, cryptoluggage-tpmd (Workstream E).

No real hardware, no real systemd, no real privilege escalation anywhere in this file - see
test/fake_tpm2/ (a fake tpm2-tools implementing real HMAC/policy-digest authorization
semantics) and the CRYPTOLUGGAGE_TPM_BACKEND=direct / CRYPTOLUGGAGE_TPMD_TOOLDIR overrides that
point tpm_ops.py at it instead of /usr/bin. Every tpm install/uninstall test mocks
subprocess.run completely - nothing in this file ever runs sudo, creates a system user, or
touches /etc/systemd, on this machine or any other.
"""

import ast
import atexit
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import isolated_env  # noqa: F401, E402  (keeps the tests off the real hardware)

_MODULE_ANCHOR_DIR = tempfile.mkdtemp(prefix="cryptoluggage-tpmd-test-anchors-")
os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = _MODULE_ANCHOR_DIR
atexit.register(shutil.rmtree, _MODULE_ANCHOR_DIR, True)

_FAKE_TPM2_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_tpm2")
_FAKE_PCR_STATE_PATH = os.path.join(_FAKE_TPM2_DIR, "_fake_tpm_pcr_state.json")

import cryptoluggage
from cryptoluggage import Luggage, PassphraseFactor
from cryptoluggage.luggage import KeyslotError, BadPasswordOrCorruptedException, LuggageAEAD
from cryptoluggage.tpmd import protocol, tpm_ops, server, units
from cryptoluggage import tpm_keyslot as _tpm_keyslot_mod
from cryptoluggage.tpm_keyslot import (
    Tpm2Factor, DirectBackend, DaemonBackend, select_backend, BIND_LEVELS,
    write_local_auth_secret, read_local_auth_secret, forget_local_auth_secret,
)
from cryptoluggage import cli_groups
from cryptoluggage.__main__ import Main, getpass_bytes


def _random_password(n=24):
    import random
    import string
    return "".join(random.choices(string.ascii_letters + string.digits, k=n))


def _tmp_path(suffix=".lug"):
    fd, path = tempfile.mkstemp(suffix=suffix)
    os.close(fd)
    os.remove(path)
    return path


@contextlib.contextmanager
def _spy_on_tool_argvs(seen_argvs: list):
    """Records every argv tpm_ops.py hands to subprocess.Popen, while still really running it
    (against the fake tpm2-tools)."""
    real_popen = subprocess.Popen

    def spying_popen(argv, *a, **kw):
        seen_argvs.append(list(argv))
        return real_popen(argv, *a, **kw)

    with unittest.mock.patch("subprocess.Popen", side_effect=spying_popen):
        yield


# --- Base class: points tpm_ops.py at test/fake_tpm2/ instead of /usr/bin ---------------------


def _prompt_text(message):
    """A prompt message (str or prompt_toolkit FormattedText) as plain text."""
    return message if isinstance(message, str) else "".join(part[1] for part in message)


class FakeTpmTestCase(unittest.TestCase):
    def setUp(self):
        self._env_patch = unittest.mock.patch.dict(os.environ, {
            "CRYPTOLUGGAGE_TPMD_TOOLDIR": _FAKE_TPM2_DIR,
            "CRYPTOLUGGAGE_TPM_BACKEND": "direct",
        })
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)
        self.addCleanup(self._reset_pcr_state)
        self._reset_pcr_state()

    @staticmethod
    def _reset_pcr_state():
        try:
            os.remove(_FAKE_PCR_STATE_PATH)
        except FileNotFoundError:
            pass

    @staticmethod
    def _set_pcr_bank(pcrs: str, value_hex: str):
        try:
            with open(_FAKE_PCR_STATE_PATH, "r") as f:
                state = json.load(f)
        except (OSError, ValueError):
            state = {}
        state[pcrs] = value_hex
        with open(_FAKE_PCR_STATE_PATH, "w") as f:
            json.dump(state, f)


# --- Protocol -----------------------------------------------------------------------------

class TestProtocol(unittest.TestCase):
    def test_frame_round_trip(self):
        payload = {"v": 1, "op": "hello"}
        framed = protocol.pack_frame(payload)
        length = protocol.read_length_prefix(framed[:4])
        self.assertEqual(length, len(framed) - 4)
        self.assertEqual(protocol.unpack_frame(framed[4:]), payload)

    def test_frame_length_cap_enforced_before_parsing(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.read_length_prefix((protocol.MAX_FRAME_BYTES + 1).to_bytes(4, "big"))

    def test_validate_request_hello(self):
        protocol.validate_request({"v": 1, "op": "hello"})

    def test_validate_request_seal_both_profiles(self):
        pt = base64.b64encode(b"x" * 32).decode()
        protocol.validate_request({"v": 1, "op": "seal", "profile": "unbound",
                                  "auth_secret": "aa" * 32, "plaintext": pt})
        protocol.validate_request({"v": 1, "op": "seal", "profile": "pcr",
                                  "pcrs": protocol.PCR_MACHINE,
                                  "auth_secret": "aa" * 32, "plaintext": pt})

    def test_validate_request_rejects_bad_pcrs(self):
        pt = base64.b64encode(b"x" * 32).decode()
        with self.assertRaises(protocol.ProtocolError):
            protocol.validate_request({"v": 1, "op": "seal", "profile": "pcr",
                                       "pcrs": "sha256:99", "auth_secret": "aa" * 32,
                                       "plaintext": pt})

    def test_validate_request_rejects_unknown_op(self):
        with self.assertRaises(protocol.ProtocolError):
            protocol.validate_request({"v": 1, "op": "tpm2_clear"})

    def _valid_unbound_container(self):
        return {
            "v": 1, "t": "tpm2-sealed",
            "primary": {"hierarchy": "o", "template": protocol.PRIMARY_TEMPLATE,
                       "name_alg": "sha256", "attributes": protocol.PRIMARY_ATTRIBUTES},
            "object": {"name_alg": "sha256", "attributes": protocol.OBJECT_ATTRIBUTES_UNBOUND},
            "policy": [], "pub": base64.b64encode(b"pub").decode(),
            "priv": base64.b64encode(b"priv").decode(),
        }

    def test_validate_container_accepts_well_formed_unbound(self):
        protocol.validate_container(self._valid_unbound_container())

    def test_validate_container_accepts_well_formed_pcr(self):
        container = self._valid_unbound_container()
        container["object"]["attributes"] = protocol.OBJECT_ATTRIBUTES_PCR
        container["policy"] = ["pcr", "authvalue"]
        container["pcrs"] = protocol.PCR_MACHINE
        protocol.validate_container(container)

    def test_validate_container_accepts_well_formed_pcr_only(self):
        """2026-10-13, owner's explicit "no extra key" opt-in: policy == ["pcr"] (no
        "authvalue") is now a deliberately VALID, separate shape (POLICY_PCR_ONLY) - PCR
        match alone is the only gate, by design, never by accident. See
        test_validate_container_rejects_pcr_bound_with_an_unrecognized_policy below for the
        regression this used to guard against, now phrased against shapes that are still
        genuinely wrong."""
        container = self._valid_unbound_container()
        container["object"]["attributes"] = protocol.OBJECT_ATTRIBUTES_PCR
        container["policy"] = ["pcr"]
        container["pcrs"] = protocol.PCR_MACHINE
        protocol.validate_container(container)
        self.assertFalse(protocol.container_requires_auth(container))

    def test_validate_container_rejects_pcr_bound_with_an_unrecognized_policy(self):
        """The single most important regression test in this file (ROADMAP.md): a PCR-bound
        object (userwithauth cleared) must carry EXACTLY one of the two frozen policy shapes
        (['pcr','authvalue'] or the explicit ['pcr']-only opt-in) - anything else (here: an
        empty policy, which on a real TPM would mean no policy was ever satisfied, and
        whatever made it to this object's creation call is suspect) must be rejected
        structurally, before any subprocess is ever spawned. This is what would, on a real
        TPM, let anyone who merely satisfies the PCR policy unseal it with no gate at all, if
        it were accepted by accident rather than as POLICY_PCR_ONLY's own explicit shape."""
        container = self._valid_unbound_container()
        container["object"]["attributes"] = protocol.OBJECT_ATTRIBUTES_PCR
        container["policy"] = []  # neither frozen shape - the exact bug being guarded against
        container["pcrs"] = protocol.PCR_MACHINE
        with self.assertRaises(protocol.ProtocolError):
            protocol.validate_container(container)

    def test_validate_container_rejects_tampered_primary_template(self):
        container = self._valid_unbound_container()
        container["primary"]["template"] = "ecc256:null:aes256cfb"  # not the pinned template
        with self.assertRaises(protocol.ProtocolError):
            protocol.validate_container(container)

    def test_validate_container_rejects_oversized_pub(self):
        container = self._valid_unbound_container()
        container["pub"] = base64.b64encode(b"x" * (protocol.MAX_CONTAINER_B64_BYTES + 1)).decode()
        with self.assertRaises(protocol.ProtocolError):
            protocol.validate_container(container)


# --- tpm_ops / fake TPM ---------------------------------------------------------------------

class TestTpmOps(FakeTpmTestCase):
    def test_seal_unseal_unbound_round_trip(self):
        pt = os.urandom(32)
        container = tpm_ops.seal_unbound("aa" * 32, pt)
        self.assertEqual(container["v"], protocol.CONTAINER_VERSION)
        self.assertEqual(container["t"], protocol.CONTAINER_TYPE)
        self.assertEqual(container["object"]["attributes"], protocol.OBJECT_ATTRIBUTES_UNBOUND)
        self.assertEqual(tpm_ops.unseal(container, "aa" * 32), pt)

    def test_seal_unseal_pcr_round_trip(self):
        pt = os.urandom(32)
        container = tpm_ops.seal_pcr(protocol.PCR_MACHINE, "aa" * 32, pt)
        self.assertEqual(container["policy"], ["pcr", "authvalue"])
        self.assertEqual(tpm_ops.unseal(container, "aa" * 32), pt)

    def test_wrong_auth_secret_fails_closed_unbound(self):
        container = tpm_ops.seal_unbound("aa" * 32, os.urandom(32))
        with self.assertRaises(tpm_ops.TpmOpsError):
            tpm_ops.unseal(container, "bb" * 32)

    def test_wrong_auth_secret_fails_closed_pcr(self):
        container = tpm_ops.seal_pcr(protocol.PCR_MACHINE, "aa" * 32, os.urandom(32))
        with self.assertRaises(tpm_ops.TpmOpsError):
            tpm_ops.unseal(container, "bb" * 32)

    def test_pcr_drift_fails_closed(self):
        container = tpm_ops.seal_pcr(protocol.PCR_MACHINE, "aa" * 32, os.urandom(32))
        self._set_pcr_bank(protocol.PCR_MACHINE, "11" * 32)
        with self.assertRaises(tpm_ops.TpmOpsError):
            tpm_ops.unseal(container, "aa" * 32)

    def test_container_shape_matches_roadmap_spec(self):
        container = tpm_ops.seal_pcr(protocol.PCR_MACHINE, "aa" * 32, os.urandom(32))
        self.assertEqual(set(container.keys()),
                         {"v", "t", "primary", "object", "policy", "pcrs", "pub", "priv"})
        self.assertEqual(container["primary"], {
            "hierarchy": "o", "template": "ecc256:null:aes128cfb", "name_alg": "sha256",
            "attributes": "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|"
                          "userwithauth",
        })

    def test_secrets_never_reach_argv(self):
        auth_secret = "cc" * 32
        pt = os.urandom(32)
        seen_argvs = []
        with _spy_on_tool_argvs(seen_argvs):
            container = tpm_ops.seal_unbound(auth_secret, pt)
            tpm_ops.unseal(container, auth_secret)
        flat = " ".join(a for argv in seen_argvs for a in argv)
        self.assertNotIn(auth_secret, flat)
        self.assertNotIn(pt.hex(), flat)
        self.assertNotIn(base64.b64encode(pt).decode(), flat)

    def test_run_only_accepts_allow_listed_tool_names(self):
        with self.assertRaises(tpm_ops.TpmOpsError):
            tpm_ops._run("tpm2_clear", [], tpm_ops._Deadline(1))

    def test_probe_reports_unreachable_not_a_crash_when_the_scratch_dir_is_unusable(self):
        """Regression for NOTE-tpmd-hello-internal-error.md: a sandboxed daemon with no
        writable runtime dir (ProtectSystem=strict, /tmp read-only, RuntimeDirectory= missing or
        not honoured) used to raise a bare OSError out of probe(), reaching the server's generic
        'internal' catch-all with no detail. It must instead fail closed with a reason."""
        missing = os.path.join(tempfile.gettempdir(), "cl-tpmd-test-does-not-exist")
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_RUNTIME_DIR": missing}):
            result = tpm_ops.probe()
        self.assertFalse(result["tpm_reachable"])
        self.assertIn("scratch directory", result["detail"])

    def test_seal_fails_closed_with_tpmopserror_when_the_scratch_dir_is_unusable(self):
        missing = os.path.join(tempfile.gettempdir(), "cl-tpmd-test-does-not-exist")
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_RUNTIME_DIR": missing}):
            with self.assertRaises(tpm_ops.TpmOpsError):
                tpm_ops.seal_unbound("aa" * 32, os.urandom(32))


class TestToolAllowListStructural(unittest.TestCase):
    """The AST-level and grep-level structural-safety checks ROADMAP.md's Workstream E
    demands - independent of runtime behavior."""

    _FORBIDDEN_COMMANDS = [
        "tpm2_clear", "tpm2_clearcontrol", "tpm2_changeauth", "tpm2_hierarchycontrol",
        "tpm2_nvdefine", "tpm2_nvwrite", "tpm2_nvread", "tpm2_nvundefine", "tpm2_nvincrement",
        "tpm2_nvextend", "tpm2_nvsetbits", "tpm2_nvcertify", "tpm2_evictcontrol",
        "tpm2_import", "tpm2_duplicate", "tpm2_certify", "tpm2_sign", "tpm2_quote",
        "tpm2_activatecredential", "tpm2_startup", "tpm2_shutdown", "tpm2_selftest",
        "tpm2_pcrextend", "tpm2_pcrreset", "tpm2_pcrallocate", "tpm2_setprimarypolicy",
    ]

    @staticmethod
    def _tpmd_dir():
        import cryptoluggage.tpmd as tpmd_pkg
        return os.path.dirname(os.path.abspath(tpmd_pkg.__file__))

    def test_every_run_call_uses_a_string_literal_tool_name(self):
        path = os.path.join(self._tpmd_dir(), "tpm_ops.py")
        with open(path, "r") as f:
            tree = ast.parse(f.read(), filename=path)
        run_calls = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "_run"
        ]
        self.assertGreater(len(run_calls), 0, "No _run() call sites found - test is stale.")
        for call in run_calls:
            self.assertGreater(len(call.args), 0, "_run() called with no positional args.")
            first = call.args[0]
            self.assertIsInstance(
                first, ast.Constant,
                f"_run() call at line {call.lineno} does not pass a literal tool name.")
            self.assertIn(first.value, tpm_ops._TOOLS,
                          f"_run() call at line {call.lineno} uses a non-allow-listed name.")

    def test_forbidden_commands_appear_nowhere_in_the_installed_payload(self):
        """Comments/docstrings included - the forbidden list lives in THIS test, not in the
        daemon's own source, so it can never be satisfied by an edit that turns a stray mention
        into code (ROADMAP.md)."""
        payload_sources = []
        for name in ("server.py", "protocol.py", "tpm_ops.py", "units.py", "__init__.py"):
            with open(os.path.join(self._tpmd_dir(), name), "r") as f:
                payload_sources.append(f.read())
        full_text = "\n".join(payload_sources)
        for forbidden in self._FORBIDDEN_COMMANDS:
            self.assertNotIn(forbidden, full_text,
                             f"Forbidden command {forbidden!r} appears in the daemon payload.")

    def test_forbidden_commands_absent_from_generated_install_script(self):
        script = units.build_install_script("testuser", "tss")
        for forbidden in self._FORBIDDEN_COMMANDS:
            self.assertNotIn(forbidden, script)


# --- units.py: installer script generation ---------------------------------------------------

class TestUnits(unittest.TestCase):
    def test_build_install_script_has_no_live_path_reference(self):
        script = units.build_install_script("testuser", "tss")
        # No reference to this repository's own checkout path, a venv, or a home directory -
        # only the fixed install locations.
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.assertNotIn(here, script)
        self.assertNotIn("site-packages", script)
        self.assertNotIn(os.path.expanduser("~"), script)
        for fixed in (units.INSTALL_DIR, "/etc/systemd/system", "/etc/sysusers.d"):
            self.assertIn(fixed, script)

    def test_build_install_script_embeds_payload_with_matching_hashes(self):
        script = units.build_install_script("testuser", "tss")
        for name in ("tpmd.py", "protocol.py", "tpm_ops.py"):
            source_name = units._PAYLOAD_SOURCE_FILES[name]
            with open(os.path.join(units._HERE, source_name), "rb") as f:
                data = f.read()
            if not data.endswith(b"\n"):
                data += b"\n"
            digest = hashlib.sha256(data).hexdigest()
            self.assertIn(digest, script,
                         f"Expected in-script hash for {name} not found - payload/hash mismatch.")

    def test_exactly_two_interpolation_sites_both_quoted(self):
        # invoking_username()/device_group_name() validate BEFORE this call in the real CLI
        # path; build_install_script() itself re-validates and must refuse a malformed value
        # rather than interpolate it unquoted.
        with self.assertRaises(units.UnitsError):
            units.build_install_script("weird$(rm -rf /)", "tss")
        script = units.build_install_script("testuser", "tss")
        self.assertEqual(script.count("INVOKING_USER="), 1)
        self.assertEqual(script.count("DEVICE_GROUP="), 1)
        self.assertIn(f"INVOKING_USER={shlex.quote('testuser')}", script)
        self.assertIn(f"DEVICE_GROUP={shlex.quote('tss')}", script)

    def test_bash_syntax_valid_if_available(self):
        if shutil.which("bash") is None:
            self.skipTest("bash not available")
        script = units.build_install_script("testuser", "tss")
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
            f.write(script)
            path = f.name
        try:
            result = subprocess.run(["bash", "-n", path], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
        finally:
            os.remove(path)

    def test_uninstall_script_touches_no_users_or_groups(self):
        script = units.build_uninstall_script()
        for forbidden in ("userdel", "groupdel", "deluser", "delgroup"):
            self.assertNotIn(forbidden, script)

    def test_invoking_username_refuses_euid_0(self):
        with unittest.mock.patch("os.geteuid", return_value=0):
            with self.assertRaises(units.UnitsError):
                units.invoking_username()

    def test_root_bootstrap_never_executes_anything_itself(self):
        """units.py is pure text generation - build_root_bootstrap returns an argv list, and
        must never itself call subprocess/os.system."""
        with unittest.mock.patch("subprocess.run") as mock_run, \
                unittest.mock.patch("subprocess.Popen") as mock_popen, \
                unittest.mock.patch("os.system") as mock_system:
            argv = units.build_root_bootstrap("#!/bin/sh\necho hi\n")
            mock_run.assert_not_called()
            mock_popen.assert_not_called()
            mock_system.assert_not_called()
        self.assertEqual(argv[0], "/usr/bin/sudo")


class TestCliTpmInstallMocksSubprocess(unittest.TestCase):
    """ROADMAP.md hard safety rule: tpm install/uninstall tests must mock subprocess.run
    completely - never actually execute an install, create a system user, or touch
    /etc/systemd, on this machine or any other."""

    def test_print_only_never_calls_subprocess(self):
        from cryptoluggage.__main__ import _cli_tpm_install
        with unittest.mock.patch("subprocess.run") as mock_run:
            with unittest.mock.patch("cryptoluggage.tpmd.units.invoking_username",
                                     return_value="testuser"), \
                    unittest.mock.patch("cryptoluggage.tpmd.units.device_group_name",
                                        return_value="tss"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    _cli_tpm_install(print_only=True, uninstall=False)
            mock_run.assert_not_called()
        self.assertIn("#!/bin/sh", buf.getvalue())

    def test_declined_confirmation_never_calls_subprocess(self):
        from cryptoluggage.__main__ import _cli_tpm_install
        with unittest.mock.patch("subprocess.run") as mock_run, \
                unittest.mock.patch("cryptoluggage.tpmd.units.invoking_username",
                                    return_value="testuser"), \
                unittest.mock.patch("cryptoluggage.tpmd.units.device_group_name",
                                    return_value="tss"), \
                unittest.mock.patch("prompt_toolkit.prompt", return_value="nope"):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit):
                _cli_tpm_install(print_only=False, uninstall=False)
            mock_run.assert_not_called()

    def test_prompt_key_tpm_install_and_uninstall_keep_the_typed_confirmation(self):
        """`tpm install|uninstall` at the prompt go through the very same typed-confirmation
        flow: a wrong text never reaches subprocess.run, the exact text does (mocked)."""
        password = _random_password()
        path = _tmp_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=bytearray(password.encode()),
                                    format_version=2, kdf="pbkdf2", allow_pbkdf2=True) as lug:
                main = Main(luggage=lug)
                for line, confirm in (("tpm install", units.INSTALL_CONFIRM_TEXT),
                                      ("tpm uninstall", "REMOVE")):
                    with unittest.mock.patch("subprocess.run") as mock_run, \
                            unittest.mock.patch("cryptoluggage.tpmd.units.invoking_username",
                                                return_value="testuser"), \
                            unittest.mock.patch("cryptoluggage.tpmd.units.device_group_name",
                                                return_value="tss"), \
                            unittest.mock.patch("cryptoluggage.__main__.shutil.which",
                                                return_value="/usr/bin/x"), \
                            unittest.mock.patch("os.path.isdir", return_value=True), \
                            unittest.mock.patch("prompt_toolkit.prompt",
                                                return_value="nope") as mock_prompt:
                        mock_run.return_value.returncode = 0
                        buf = io.StringIO()
                        with contextlib.redirect_stdout(buf):
                            main.dispatch_tokens(line.split())
                        mock_run.assert_not_called()
                        self.assertIn("Nothing was", buf.getvalue())
                        self.assertIn(confirm, _prompt_text(mock_prompt.call_args.args[0]))
                        mock_prompt.return_value = confirm
                        with contextlib.redirect_stdout(io.StringIO()):
                            main.dispatch_tokens(line.split())
                        mock_run.assert_called_once()
                    # --print-only prints and never runs anything
                    with unittest.mock.patch("subprocess.run") as mock_run, \
                            unittest.mock.patch("cryptoluggage.tpmd.units.invoking_username",
                                                return_value="testuser"), \
                            unittest.mock.patch("cryptoluggage.tpmd.units.device_group_name",
                                                return_value="tss"):
                        with contextlib.redirect_stdout(io.StringIO()) as out:
                            main.dispatch_tokens(line.split() + ["--print-only"])
                        mock_run.assert_not_called()
                        self.assertIn("#!/bin/sh", out.getvalue())
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_uninstall_print_only_never_calls_subprocess(self):
        from cryptoluggage.__main__ import _cli_tpm_uninstall
        with unittest.mock.patch("subprocess.run") as mock_run:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _cli_tpm_uninstall(print_only=True)
            mock_run.assert_not_called()
        self.assertIn("#!/bin/sh", buf.getvalue())


class TestPrintOnlyStdoutIsTheScript(unittest.TestCase):
    """`cl tpm (un)install --print-only > script`: the file is the script and nothing else, so it parses and has the
    SHA-256 that `cl tpm install` announces. The whole `cl` command runs in a process of its own; the script is only
    parsed (`sh -n`), never run."""

    # the one way to run the script goes through build_root_bootstrap: it raises here
    _CL = """
import sys
import prompt_toolkit
from cryptoluggage import __main__ as cli
from cryptoluggage.tpmd import units
def never(*args, **kwargs):
    raise AssertionError("the script was about to be run")
units.build_root_bootstrap = never
units.invoking_username = lambda: "testuser"
units.device_group_name = lambda *args: "tss"
units.tpm_tools_missing = lambda *args: []
cli._installer_unsupported_reason = lambda group: None
prompt_toolkit.prompt = lambda *args, **kwargs: "no"
sys.argv = ["cl"] + sys.argv[1:]
cli.__main__()
"""

    def cl(self, *words):
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        environment = dict(os.environ, CRYPTOLUGGAGE_NO_UPDATE_CHECK="1", COLUMNS="200",
                           PYTHONPATH=isolated_env.child_pythonpath(
                               *os.environ.get("PYTHONPATH", "").split(os.pathsep), root))
        return subprocess.run([sys.executable, "-c", self._CL, *words], env=environment, capture_output=True,
                              timeout=300)

    def assert_parses(self, script: bytes):
        done = subprocess.run([shutil.which("sh"), "-n"], input=script, capture_output=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr.decode())

    @unittest.skipUnless(shutil.which("sh"), "needs sh")
    def test_install_has_the_announced_hash_and_no_system_info(self):
        printed = self.cl("tpm", "install", "--print-only")
        self.assertEqual(printed.returncode, 0, printed.stderr.decode())
        self.assertTrue(printed.stdout.startswith(b"#!/bin/sh\n"), printed.stdout[:300])
        self.assert_parses(printed.stdout)
        asked = self.cl("tpm", "install")
        announced = re.search(r"SHA-256 ([0-9a-f]{64})", asked.stdout.decode())
        self.assertIsNotNone(announced, asked.stdout.decode())
        self.assertIn("Nothing was installed", asked.stdout.decode())
        self.assertEqual(hashlib.sha256(printed.stdout).hexdigest(), announced.group(1))
        for done in (printed, asked):                           # the box is gone, not moved to stderr
            self.assertNotIn("System info", done.stdout.decode() + done.stderr.decode())

    @unittest.skipUnless(shutil.which("sh"), "needs sh")
    def test_uninstall_print_only_is_the_script_and_without_it_nothing_changed(self):
        script = (units.build_uninstall_script() + "\n").encode()
        for option in ("--print-only", "--print"):              # argparse takes an abbreviation too
            with self.subTest(option=option):
                printed = self.cl("tpm", "uninstall", option)
                self.assertEqual((printed.returncode, printed.stdout), (0, script), printed.stderr.decode())
                self.assertNotIn("System info", printed.stderr.decode())
        self.assert_parses(script)
        asked = self.cl("tpm", "uninstall")
        self.assertIn("Nothing was uninstalled", asked.stdout.decode())
        self.assertIn("System info", asked.stdout.decode())


# --- server.py -----------------------------------------------------------------------------

class TestServer(unittest.TestCase):
    def setUp(self):
        self._env_patch = unittest.mock.patch.dict(os.environ, {
            "CRYPTOLUGGAGE_TPMD_TOOLDIR": _FAKE_TPM2_DIR,
        })
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)
        try:
            os.remove(_FAKE_PCR_STATE_PATH)
        except FileNotFoundError:
            pass
        self.sock_dir = tempfile.mkdtemp()
        self.sock_path = os.path.join(self.sock_dir, "tpmd.sock")
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.sock_path)
        self.listener.listen(server.SOCKET_BACKLOG)
        self.thread = threading.Thread(
            target=server.serve_forever,
            args=(self.listener,), kwargs={"idle_timeout": 2, "ready_notify": False},
            daemon=True)
        self.thread.start()
        self.addCleanup(self._join_thread)
        self.addCleanup(lambda: shutil.rmtree(self.sock_dir, ignore_errors=True))

    def _join_thread(self):
        self.thread.join(timeout=10)

    def _call(self, msg, timeout=5):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(self.sock_path)
        sock.sendall(protocol.pack_frame(msg))
        prefix = sock.recv(4)
        length = int.from_bytes(prefix, "big")
        body = b""
        while len(body) < length:
            body += sock.recv(length - len(body))
        sock.close()
        return json.loads(body.decode())

    def test_hello(self):
        resp = self._call({"v": 1, "op": "hello"})
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["protocol_versions"], [1])
        self.assertIn("param_encryption", resp)
        self.assertFalse(resp["param_encryption"])  # ships false until real-hw check passes

    def test_seal_then_unseal_round_trip(self):
        pt = base64.b64encode(os.urandom(32)).decode()
        seal_resp = self._call({"v": 1, "op": "seal", "profile": "unbound",
                               "auth_secret": "aa" * 32, "plaintext": pt})
        self.assertTrue(seal_resp["ok"])
        unseal_resp = self._call({"v": 1, "op": "unseal", "container": seal_resp["container"],
                                 "auth_secret": "aa" * 32})
        self.assertTrue(unseal_resp["ok"])
        self.assertEqual(unseal_resp["plaintext"], pt)

    def test_wrong_auth_secret_returns_tpm_refused_not_a_crash(self):
        pt = base64.b64encode(os.urandom(32)).decode()
        seal_resp = self._call({"v": 1, "op": "seal", "profile": "unbound",
                               "auth_secret": "aa" * 32, "plaintext": pt})
        resp = self._call({"v": 1, "op": "unseal", "container": seal_resp["container"],
                          "auth_secret": "bb" * 32})
        self.assertFalse(resp["ok"])
        self.assertIn(resp["error"], protocol.ERROR_CODES)

    def test_unsupported_version(self):
        resp = self._call({"v": 999, "op": "hello"})
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"], "unsupported_version")

    def test_bad_request_unknown_op(self):
        resp = self._call({"v": 1, "op": "not_a_real_op"})
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"], "bad_request")

    def test_malformed_requests_do_not_leak_the_in_flight_rate_limit_slot(self):
        """Regression test for a bug caught in review: an early return from _reader_thread
        (bad_request/unsupported_version) used to skip rate_limiter.leave(uid), permanently
        consuming one of this uid's IN_FLIGHT_CAP_PER_UID slots per malformed request - a
        self-inflicted lockout after just a few bad frames, all from the same test-process uid."""
        for _ in range(server.IN_FLIGHT_CAP_PER_UID + 2):
            resp = self._call({"v": 1, "op": "not_a_real_op"})
            self.assertEqual(resp["error"], "bad_request")
        # If the in-flight slot leaked, this legitimate request would get "rate_limited"
        # instead of a real answer.
        resp = self._call({"v": 1, "op": "hello"})
        self.assertTrue(resp["ok"])

    def test_pcr_bound_without_authvalue_container_rejected_by_daemon_itself(self):
        tampered = {
            "v": 1, "t": "tpm2-sealed",
            "primary": {"hierarchy": "o", "template": protocol.PRIMARY_TEMPLATE,
                       "name_alg": "sha256", "attributes": protocol.PRIMARY_ATTRIBUTES},
            "object": {"name_alg": "sha256", "attributes": protocol.OBJECT_ATTRIBUTES_PCR},
            "policy": ["pcr"],  # authvalue omitted
            "pcrs": protocol.PCR_MACHINE,
            "pub": base64.b64encode(b"x").decode(), "priv": base64.b64encode(b"y").decode(),
        }
        resp = self._call({"v": 1, "op": "unseal", "container": tampered, "auth_secret": "aa" * 32})
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"], "bad_request")

    def test_idle_exit_never_calls_shutdown_only_close(self):
        real_shutdown = socket.socket.shutdown
        shutdown_called = []

        def spying_shutdown(self_sock, *a, **kw):
            shutdown_called.append(True)
            return real_shutdown(self_sock, *a, **kw)

        with unittest.mock.patch.object(socket.socket, "shutdown", spying_shutdown):
            self.thread.join(timeout=10)
        self.assertFalse(self.thread.is_alive())
        self.assertEqual(shutdown_called, [])


# --- Tpm2Factor / DirectBackend / DaemonBackend -----------------------------------------------

class TestTpm2Factor(FakeTpmTestCase):
    def test_wrap_unwrap_round_trip_unbound(self):
        factor = Tpm2Factor(bind="none")
        master_key = os.urandom(LuggageAEAD.key_length_bytes)
        wrapped = factor.wrap(master_key, "luggage-id-1", "slot-1", {})
        recovered = factor.unwrap(wrapped, "luggage-id-1", "slot-1", {})
        self.assertEqual(recovered, master_key)

    def test_wrap_unwrap_round_trip_pcr(self):
        factor = Tpm2Factor(bind="machine")
        master_key = os.urandom(LuggageAEAD.key_length_bytes)
        wrapped = factor.wrap(master_key, "luggage-id-2", "slot-2", {})
        recovered = factor.unwrap(wrapped, "luggage-id-2", "slot-2", {})
        self.assertEqual(recovered, master_key)

    def test_unwrap_returns_none_without_raising_when_no_local_secret(self):
        factor = Tpm2Factor(bind="none")
        master_key = os.urandom(LuggageAEAD.key_length_bytes)
        wrapped = factor.wrap(master_key, "luggage-id-3", "slot-3", {})
        forget_local_auth_secret("luggage-id-3", "slot-3")
        result = Tpm2Factor(bind="none").unwrap(wrapped, "luggage-id-3", "slot-3", {})
        self.assertIsNone(result)

    def test_unwrap_never_raises_when_backend_unavailable(self):
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TPM": "1"}):
            factor = Tpm2Factor(bind="none")
            result = factor.unwrap(b'{"v":1,"t":"tpm2-sealed"}', "lid", "sid", {})
            self.assertIsNone(result)
            self.assertIsNotNone(factor.last_error)

    def test_malformed_container_is_an_ordinary_miss(self):
        factor = Tpm2Factor(bind="none")
        self.assertIsNone(factor.unwrap(b"not json", "lid", "sid", {}))
        self.assertIsNone(factor.unwrap(b"{}", "lid", "sid", {}))


class TestBackendSelection(unittest.TestCase):
    def test_no_tpm_env_disables(self):
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_NO_TPM": "1"}):
            self.assertIsNone(select_backend())

    def test_explicit_override_none(self):
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPM_BACKEND": "none"}):
            self.assertIsNone(select_backend())

    def test_explicit_override_direct(self):
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPM_BACKEND": "direct"}):
            self.assertIsInstance(select_backend(), DirectBackend)

    def test_unavailable_when_nothing_reachable(self):
        with unittest.mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CRYPTOLUGGAGE_TPM_BACKEND", None)
            os.environ.pop("CRYPTOLUGGAGE_NO_TPM", None)
            with unittest.mock.patch("cryptoluggage.tpm_keyslot._socket_connectable",
                                     return_value=False), \
                    unittest.mock.patch("os.access", return_value=False):
                self.assertIsNone(select_backend())


# --- Full Luggage integration -----------------------------------------------------------------

class TestLuggageIntegration(FakeTpmTestCase):
    @contextlib.contextmanager
    def _v2_lug(self):
        password = _random_password()
        path = _tmp_path()
        try:
            lug = Luggage._create_new_for_tests(path=path, passphrase=bytearray(password.encode()),
                                     format_version=2, kdf="pbkdf2", allow_pbkdf2=True)
            yield password, path, lug
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_multiple_bind_levels_coexist(self):
        with self._v2_lug() as (password, path, lug):
            with lug:
                slot_none = lug.enroll_keyslot(Tpm2Factor(bind="none"))
                slot_machine = lug.enroll_keyslot(Tpm2Factor(bind="machine"))
                slot_os = lug.enroll_keyslot(Tpm2Factor(bind="os"))
                self.assertEqual(len({slot_none, slot_machine, slot_os}), 3)
                with self.assertRaises(KeyslotError):
                    lug.enroll_keyslot(Tpm2Factor(bind="machine"))

    def test_open_via_tpm_only(self):
        with self._v2_lug() as (password, path, lug):
            with lug:
                lug.enroll_keyslot(Tpm2Factor(bind="none"))
            with Luggage(path=path, passphrase=None, try_tpm=True) as reopened:
                self.assertEqual(reopened._unlocked_slot_type, "tpm2")

    @contextlib.contextmanager
    def _v2_lug(self):
        """format_version 2 equivalent of _v2_lug - TPM wrap()/unwrap() never reference
        format_version at all (see KeyslotFactor/_keyslot_wrap_aad), so this is the same
        fake-backend fixture against a format_version 2 Luggage instead of 2."""
        password = _random_password()
        path = _tmp_path()
        try:
            lug = Luggage.create_new(path=path, passphrase=bytearray(password.encode()),
                                     format_version=2)
            yield password, path, lug
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_open_via_tpm_only_format_version_2(self):
        """TPM/FIDO2 open support used to be passphrase-only for format_version 2 (a known,
        explicitly scoped gap) - _open()'s v2/v2 branches are now unified past the
        "where do the slots live on disk" split, so the exact same trial-unlock machinery
        applies. Mirrors test_open_via_tpm_only exactly, just against a v2 Luggage."""
        with self._v2_lug() as (password, path, lug):
            with lug:
                lug.enroll_keyslot(Tpm2Factor(bind="none"))
            with Luggage(path=path, passphrase=None, try_tpm=True) as reopened:
                self.assertEqual(reopened.params.format_version, 2)
                self.assertEqual(reopened._unlocked_slot_type, "tpm2")

    def test_multiple_bind_levels_coexist_format_version_2(self):
        """Originally failed (not a bug in TPM/FIDO2 open support, but a real, pre-existing
        gap it exposed): an initial passphrase slot plus one TPM-sealed slot is 2949 bytes
        (fits the 4032-byte MAX_BLOCK_SIZE keyslots row); a second TPM slot pushed it to
        4931 bytes, over the limit, since format_version 2's keyslots row was a single,
        unchained block. Now chains (see _pack_keyslots_row_chain/_read_keyslots_row_chain)
        - this is the exact scenario that motivated adding that."""
        with self._v2_lug() as (password, path, lug):
            with lug:
                slot_none = lug.enroll_keyslot(Tpm2Factor(bind="none"))
                slot_machine = lug.enroll_keyslot(Tpm2Factor(bind="machine"))
                slot_os = lug.enroll_keyslot(Tpm2Factor(bind="os"))
                self.assertEqual(len({slot_none, slot_machine, slot_os}), 3)
                with self.assertRaises(KeyslotError):
                    lug.enroll_keyslot(Tpm2Factor(bind="machine"))
            with Luggage(path=path, passphrase=None, try_tpm=True) as reopened:
                self.assertEqual(reopened._unlocked_slot_type, "tpm2")
                self.assertEqual(len(reopened.list_keyslots()), 4)

    def test_revoke_forgets_local_auth_secret_format_version_2(self):
        with self._v2_lug() as (password, path, lug):
            with lug:
                slot_id = lug.enroll_keyslot(Tpm2Factor(bind="none"))
                self.assertIsNotNone(read_local_auth_secret(lug.params.luggage_id, slot_id))
                lug.revoke_keyslot(slot_id)
                self.assertIsNone(read_local_auth_secret(lug.params.luggage_id, slot_id))

    def test_revoke_forgets_local_auth_secret(self):
        with self._v2_lug() as (password, path, lug):
            with lug:
                slot_id = lug.enroll_keyslot(Tpm2Factor(bind="none"))
                self.assertIsNotNone(read_local_auth_secret(lug.params.luggage_id, slot_id))
                lug.revoke_keyslot(slot_id)
                self.assertIsNone(read_local_auth_secret(lug.params.luggage_id, slot_id))

    def test_no_regression_when_tpm_unavailable(self):
        """cl open with no daemon and no direct device access behaves exactly as today: a
        Tpm2Factor is still tried (try_tpm defaults True), but select_backend() finds nothing
        reachable, so it is an ordinary miss - not a crash, not a different exception type."""
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPM_BACKEND": "none"}):
            with self._v2_lug() as (password, path, lug):
                lug.close()
                with Luggage(path=path, passphrase=bytearray(password.encode())) as reopened:
                    self.assertEqual(reopened._unlocked_slot_type, "passphrase")
                with self.assertRaises(BadPasswordOrCorruptedException):
                    Luggage(path=path, passphrase=None, try_tpm=True)

    def test_tpm_keyslots_present_gate(self):
        with self._v2_lug() as (password, path, lug):
            self.assertFalse(Luggage.tpm_keyslots_present(path))
            with lug:
                lug.enroll_keyslot(Tpm2Factor(bind="none"))
            self.assertTrue(Luggage.tpm_keyslots_present(path))

    def test_tpm_keyslots_present_false_for_v1_and_missing(self):
        self.assertFalse(Luggage.tpm_keyslots_present("/nonexistent/path.lug"))
        path = _tmp_path()
        try:
            with Luggage._create_new_for_tests(path=path, passphrase=bytearray(b"x" * 10),
                                    format_version=1, kdf="pbkdf2", allow_pbkdf2=True):
                pass
            self.assertFalse(Luggage.tpm_keyslots_present(path))
        finally:
            os.remove(path)

    def test_keys_listing_shows_pcr_binding_and_auth_scope(self):
        with self._v2_lug() as (password, path, lug):
            with lug:
                lug.enroll_keyslot(Tpm2Factor(bind="machine"))
                tpm_slots = [s for s in lug.list_keyslots() if s["type"] == "tpm2"]
                self.assertEqual(len(tpm_slots), 1)
                self.assertEqual(tpm_slots[0]["pcr_binding"], "machine")
                self.assertEqual(tpm_slots[0]["auth_scope"], "persistent")


# --- Non-passphrase-session guard -------------------------------------------------------------

class TestNonPassphraseSessionGuard(FakeTpmTestCase):
    @contextlib.contextmanager
    def _v2_lug_with_tpm(self):
        password = _random_password()
        path = _tmp_path()
        try:
            lug = Luggage._create_new_for_tests(path=path, passphrase=bytearray(password.encode()),
                                     format_version=2, kdf="pbkdf2", allow_pbkdf2=True)
            with lug:
                lug.enroll_keyslot(Tpm2Factor(bind="none"))
            lug.close()
            reopened = Luggage(path=path, passphrase=None, try_tpm=True)
            self.assertEqual(reopened._unlocked_slot_type, "tpm2")
            yield password, path, reopened
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_change_password_from_a_tpm_session_does_not_ask_for_the_current_one(self):
        """An open luggage allows key changes without re-authentication."""
        with self._v2_lug_with_tpm() as (password, path, lug):
            main = Main(luggage=lug)
            calls = [bytearray(b"newpass123456"), bytearray(b"newpass123456")]
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                     side_effect=calls) as mock_getpass:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    result = main.change_password()
                self.assertTrue(result)
                self.assertEqual(mock_getpass.call_count, 2)

    def test_revoke_passphrase_slot_from_a_tpm_session_needs_only_the_typed_confirmation(self):
        with self._v2_lug_with_tpm() as (password, path, lug):
            main = Main(luggage=lug)
            passphrase_slot = next(
                s["slot_id"] for s in lug.list_keyslots() if s["type"] == "passphrase")
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes") as mock_getpass, \
                    unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                        return_value="wrong"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    result = main.revoke_keyslot(passphrase_slot)
                self.assertFalse(result)
                mock_getpass.assert_not_called()
            self.assertEqual(
                len([s for s in lug.list_keyslots() if s["type"] == "passphrase"]), 1)

    def test_revoke_another_tpm_slot_from_a_tpm_session_asks_for_no_passphrase(self):
        with self._v2_lug_with_tpm() as (password, path, lug):
            main = Main(luggage=lug)
            lug.enroll_keyslot(Tpm2Factor(bind="machine"))
            tpm_slot = next(
                s["slot_id"] for s in lug.list_keyslots()
                if s["type"] == "tpm2" and s["pcr_binding"] == "machine")
            # No re-authentication on removal (owner's call, 2026-11-01): a lost passphrase
            # must not block cleaning up keyslots from a TPM session.
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes") as mock_getpass:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    result = main.revoke_keyslot(tpm_slot)
                self.assertTrue(result)
                mock_getpass.assert_not_called()



# --- Command groups: key add --tpm-<mode> / key remove / key pass through the prompt front-ends ----------

class TestGroupedKeyCommandsWithFakeTpm(FakeTpmTestCase):
    """The user-visible `key add --tpm-<machine|os|session>`, `key remove [slot_id]` and `key
    pass`, driven through Main.dispatch_tokens exactly as the prompt does, over the fake tpm2
    tools. Every keyslot guard must still trigger through these front-ends (they only choose
    WHICH slot; revoke_keyslot's confirmations do the guarding)."""

    def setUp(self):
        super().setUp()
        self._runtime_dir = tempfile.mkdtemp(prefix="cl-test-runtime-")
        env = unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_RUNTIME_DIR": self._runtime_dir})
        env.start()
        self.addCleanup(env.stop)
        self.addCleanup(shutil.rmtree, self._runtime_dir, True)

    @contextlib.contextmanager
    def _lug(self):
        password = _random_password()
        path = _tmp_path()
        try:
            lug = Luggage._create_new_for_tests(path=path, passphrase=bytearray(password.encode()),
                                     format_version=2, kdf="pbkdf2", allow_pbkdf2=True)
            yield password, path, lug
        finally:
            try:
                lug.close()
            except Exception:
                pass
            if os.path.exists(path):
                os.remove(path)

    @staticmethod
    def _run(main, line, prompt=None, getpass=None):
        buf = io.StringIO()
        patches = []
        if prompt is not None:
            patches.append(unittest.mock.patch("cryptoluggage.__main__.prompt_toolkit.prompt",
                                               side_effect=prompt if isinstance(prompt, list) else None,
                                               return_value=None if isinstance(prompt, list) else prompt))
        if getpass is not None:
            patches.append(unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                               side_effect=getpass))
        with contextlib.ExitStack() as stack:
            mocks = [stack.enter_context(p) for p in patches]
            stack.enter_context(contextlib.redirect_stdout(buf))
            main.dispatch_tokens(shlex.split(line))
        return buf.getvalue(), mocks

    def _tpm_slots(self, lug):
        return [s for s in lug.list_keyslots() if s["type"] == "tpm2"]

    # --- key add --tpm-<mode> end to end ------------------------------------------------------------

    def test_add_tpm_levels_enroll_the_right_factor_with_the_existing_confirmations(self):
        cases = (
            ("machine", "MACHINE", "machine", "persistent"),
            ("os", "OS", "os", "persistent"),
            ("session", "REBOOT", "none", "session"),
        )
        for mode, confirm, binding, scope in cases:
            with self._lug() as (password, path, lug):
                main = Main(luggage=lug)
                # wrong confirmation: nothing enrolled
                out, _ = self._run(main, f"key add tpm-{mode}", prompt="nope")
                self.assertIn("Typed text did not match", out)
                self.assertEqual(self._tpm_slots(lug), [], msg=mode)
                out, mocks = self._run(main, f"key add tpm-{mode}", prompt=confirm)
                slots = self._tpm_slots(lug)
                self.assertEqual(len(slots), 1, msg=mode + out)
                self.assertEqual((slots[0]["pcr_binding"], slots[0]["auth_scope"]),
                                 (binding, scope), msg=mode)
                self.assertIn(confirm, _prompt_text(mocks[0].call_args.args[0]))
                # The preamble is printed in a word-wrapped box (_print_message_box), so a
                # multi-word phrase can straddle a line break (and the box's own border
                # characters) - strip the box drawing and normalize whitespace first rather
                # than asserting on the exact wrapped substring.
                normalized_out = " ".join(out.translate(
                    {ord(c): " " for c in "╭╮╰╯│─"}).split())
                if scope == "session":
                    self.assertIn("stops working at the next reboot", normalized_out)
                    # the old persistent unbound level is NOT what `session` creates
                    self.assertNotEqual(slots[0]["auth_scope"], "persistent")
                else:
                    self.assertNotIn("stops working at the next reboot", normalized_out)

    def test_add_tpm_bad_mode_enrolls_nothing_and_never_touches_the_tpm(self):
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            with unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend") as backend:
                with self.assertRaisesRegex(cli_groups.GroupError,
                                            "no longer takes a type or a mode"):
                    self._run(main, "key add tpm frobnicate", prompt="MACHINE")
                backend.assert_not_called()
            self.assertEqual(self._tpm_slots(lug), [])

    def test_add_tpm_same_level_twice_says_already_enrolled(self):
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            self._run(main, "key add tpm-machine", prompt="MACHINE")
            out, mocks = self._run(main, "key add tpm-machine", prompt="x")
            self.assertIn("already enrolled", out)
            self.assertEqual(len(self._tpm_slots(lug)), 1)

    def test_add_tpm_unavailable_message_names_the_new_commands(self):
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            with unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend", return_value=None):
                out, _ = self._run(main, "key add tpm-machine")
            self.assertIn("cl tpm info", out)
            self.assertIn("cl tpm install", out)
            self.assertNotIn("tpm-status", out)
            self.assertNotIn("tpm-install", out)

    def test_add_tpm_reports_daemon_ok_false_instead_of_attempting_to_seal(self):
        """Regression for NOTE-tpmd-hello-internal-error.md: the guided add-tpm flow used to
        read hello()['tpm_reachable'] with a default of True, so a daemon-level failure (ok:
        False - e.g. a sandboxed daemon that could not use its scratch dir) fell through
        silently into an attempted, doomed seal instead of being reported up front."""
        fake = _ScriptedListener([
            {"v": 1, "ok": False, "error": "internal", "detail": "Internal error."},
        ])
        self.addCleanup(fake.close)
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            with unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend",
                                     return_value=DaemonBackend(fake.path)):
                out, _ = self._run(main, "key add tpm-machine", prompt="MACHINE")
            self.assertIn("cryptoluggage-tpmd refused: internal (Internal error.)", out)
            self.assertEqual(self._tpm_slots(lug), [])
            self.assertEqual(fake.connections, 1)

    # --- key remove: no type-based addressing any more, just slot_id or a listing -----------------

    def test_key_rm_is_a_short_alias_of_key_remove(self):
        from cryptoluggage import cli_groups
        for surface in ("shell", "cli"):
            a = cli_groups.resolve(["key", "rm", "abc", "force"], surface)
            b = cli_groups.resolve(["key", "remove", "abc", "force"], surface)
            self.assertEqual((a.kind, a.command, a.args), (b.kind, b.command, b.args))
            self.assertEqual(a.kind, "command")
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            self.assertIn("There is no keyslot 'nope'", self._run(main, "key rm nope")[0])

    def test_remove_by_slot_id_works_regardless_of_type_and_a_bad_id_is_refused(self):
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            passphrase_slot = next(s["slot_id"] for s in lug.list_keyslots()
                                   if s["type"] == "passphrase")
            self.assertIn("There is no keyslot 'nope'", self._run(main, "key remove nope")[0])
            machine = lug.enroll_keyslot(Tpm2Factor(bind="machine"))
            os_slot = lug.enroll_keyslot(Tpm2Factor(bind="os"))
            # more than one keyslot: no id given lists them all and asks, picks none
            out, _ = self._run(main, "key remove")
            self.assertIn("There are 3 keyslots", out)
            self.assertIn(machine[:6], out)
            self.assertIn(os_slot[:6], out)
            self.assertIn(passphrase_slot[:6], out)
            self.assertEqual(len(lug.list_keyslots()), 3)
            # any slot_id removes that exact slot, regardless of its type
            out, _ = self._run(main, f"key remove {machine}")
            self.assertIn(f"Revoked keyslot {machine}.", out)
            self.assertEqual([s["slot_id"] for s in self._tpm_slots(lug)], [os_slot])
            out, _ = self._run(main, f"key remove {os_slot}")
            self.assertIn(f"Revoked keyslot {os_slot}.", out)
            self.assertEqual(self._tpm_slots(lug), [])
            # exactly one keyslot left: no id given removes it directly (subject to the
            # never-leave-zero-keyslots guard, which fires here)
            out, _ = self._run(main, "key remove")
            self.assertIn("last remaining keyslot", out)
            self.assertEqual(len(lug.list_keyslots()), 1)

    # --- the guards still trigger through the front-ends -----------------------------------------

    @staticmethod
    def _passphrase_slot(lug):
        return next(s["slot_id"] for s in lug.list_keyslots() if s["type"] == "passphrase")

    def test_tier3_typed_confirmation_still_guards_removing_the_last_passphrase(self):
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            lug.enroll_keyslot(Tpm2Factor(bind="machine"))
            passphrase_slot = self._passphrase_slot(lug)
            out, mocks = self._run(main, f"key remove {passphrase_slot}", prompt="wrong text")
            self.assertIn("NOPASS",
                          _prompt_text(mocks[0].call_args.args[0]))
            self.assertIn("Keyslot not revoked", out)
            self.assertEqual(len(lug.list_keyslots()), 2)
            out, _ = self._run(main, f"key remove {passphrase_slot}",
                               prompt="NOPASS")
            self.assertIn("Revoked keyslot", out)
            self.assertEqual([s["type"] for s in lug.list_keyslots()], ["tpm2"])

    def test_force_skips_only_the_typed_confirmation(self):
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            tpm_slot = lug.enroll_keyslot(Tpm2Factor(bind="machine"))
            passphrase_slot = self._passphrase_slot(lug)
            out, mocks = self._run(main, f"key remove {passphrase_slot} --force", prompt="unused")
            mocks[0].assert_not_called()
            self.assertIn("Revoked keyslot", out)
            # ...but never the last-keyslot rule
            out, _ = self._run(main, f"key remove {tpm_slot} --force", prompt="unused")
            self.assertIn("last remaining keyslot", out)
            self.assertEqual(len(lug.list_keyslots()), 1)

    def test_session_only_remainder_is_refused_outright_even_with_force(self):
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            lug.enroll_keyslot(Tpm2Factor(bind="none", session=True))
            passphrase_slot = self._passphrase_slot(lug)
            for line in (f"key remove {passphrase_slot}", f"key remove {passphrase_slot} --force"):
                out, mocks = self._run(main, line, prompt="NOPASS")
                self.assertIn("session-scoped slot remaining", out, msg=line)
                self.assertEqual(len(lug.list_keyslots()), 2)

    def test_tier4_warning_is_shown_for_an_os_bound_only_remainder(self):
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            lug.enroll_keyslot(Tpm2Factor(bind="os"))
            passphrase_slot = self._passphrase_slot(lug)
            out, mocks = self._run(main, f"key remove {passphrase_slot}", prompt="wrong")
            self.assertIn("bind=os", re.sub(r"\s*[│\n]\s*", " ", out))
            self.assertEqual(len(lug.list_keyslots()), 2)

    @contextlib.contextmanager
    def _tpm_session(self):
        with self._lug() as (password, path, lug):
            lug.enroll_keyslot(Tpm2Factor(bind="none"))
            lug.close()
            reopened = Luggage(path=path, passphrase=None, try_tpm=True)
            self.assertEqual(reopened._unlocked_slot_type, "tpm2")
            try:
                yield password, path, reopened
            finally:
                reopened.close()

    def test_remove_passphrase_from_a_tpm_session_needs_only_the_typed_confirmation(self):
        with self._tpm_session() as (password, path, lug):
            main = Main(luggage=lug)
            passphrase_slot = self._passphrase_slot(lug)
            # No passphrase re-authentication (a lost passphrase must not block cleanup): the
            # tier-3 typed confirmation is the only gate.
            out, mocks = self._run(main, f"key remove {passphrase_slot}", prompt="wrong")
            self.assertNotIn("Incorrect passphrase", out)
            self.assertIn("Typed text did not match", out)
            self.assertEqual(len([s for s in lug.list_keyslots() if s["type"] == "passphrase"]), 1)

    def test_remove_tpm_of_another_slot_from_a_tpm_session_asks_for_no_passphrase(self):
        with self._tpm_session() as (password, path, lug):
            main = Main(luggage=lug)
            other = lug.enroll_keyslot(Tpm2Factor(bind="machine"))
            out, _ = self._run(main, f"key remove {other}")
            self.assertNotIn("Incorrect passphrase", out)
            self.assertIn(f"Revoked keyslot {other}.", out)

    def test_key_pass_from_a_tpm_session_asks_only_for_the_new_passphrase(self):
        """An open luggage allows key changes without re-authentication."""
        with self._tpm_session() as (password, path, lug):
            main = Main(luggage=lug)
            new = "newpass123456"
            out, mocks = self._run(main, "key pass", getpass=[bytearray(new.encode()), bytearray(new.encode())])
            self.assertEqual([call.kwargs["prompt"] for call in mocks[0].call_args_list],
                             ["New passphrase: ", "Repeat new passphrase: "])
            self.assertIn("Passphrase changed successfully.", out)
            self.assertFalse(os.path.exists(path + ".bak"))
            lug.close()
            with Luggage(path=path, passphrase=new, try_tpm=False) as reopened:
                self.assertEqual(reopened._unlocked_slot_type, "passphrase")
            with self.assertRaises(BadPasswordOrCorruptedException):
                Luggage(path=path, passphrase=password, try_tpm=False)

    def test_key_pass_that_cannot_tell_which_passphrase_slot_says_so(self):
        with self._tpm_session() as (password, path, lug):
            main = Main(luggage=lug)
            lug.enroll_keyslot(PassphraseFactor("a second passphrase 987"))
            out, _ = self._run(main, "key pass", getpass=[bytearray(b"newpass123456"), bytearray(b"newpass123456")])
            self.assertIn("several passphrase keyslots", " ".join(out.replace("│", " ").split()))
            self.assertNotIn("changed successfully", out)

    # --- review additions ------------------------------------------------------------------------

    def test_force_skips_the_typed_confirmation_and_no_passphrase_is_asked(self):
        """`--force` skips the tier-3 typed confirmation; removal never asks for the
        passphrase from a TPM session."""
        with self._tpm_session() as (password, path, lug):
            main = Main(luggage=lug)
            passphrase_slot = self._passphrase_slot(lug)
            out, mocks = self._run(main, f"key remove {passphrase_slot} --force", prompt="unused")
            mocks[0].assert_not_called()
            self.assertIn("Revoked keyslot", out)
            self.assertEqual([s["type"] for s in lug.list_keyslots()], ["tpm2"])

    def test_session_only_guard_does_not_over_refuse(self):
        """The fixed guard (auth_scope) fires only when EVERY remaining slot is session-scoped:
        a persistent TPM slot next to a session one leaves the ordinary tier-3 confirmation,
        and a persistent-only remainder is never mistaken for a session one."""
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            lug.enroll_keyslot(Tpm2Factor(bind="none", session=True))
            lug.enroll_keyslot(Tpm2Factor(bind="machine"))
            passphrase_slot = self._passphrase_slot(lug)
            out, mocks = self._run(main, f"key remove {passphrase_slot}", prompt="wrong")
            self.assertNotIn("session-scoped slot remaining", out)
            self.assertIn("NOPASS",
                          _prompt_text(mocks[0].call_args.args[0]))
            self.assertIn("Keyslot not revoked", out)
            self.assertEqual(len(lug.list_keyslots()), 3)
        with self._lug() as (password, path, lug):
            main = Main(luggage=lug)
            lug.enroll_keyslot(Tpm2Factor(bind="none"))    # the old persistent unbound level
            passphrase_slot = self._passphrase_slot(lug)
            out, mocks = self._run(main, f"key remove {passphrase_slot}", prompt="wrong")
            self.assertNotIn("session-scoped slot remaining", out)
            self.assertIn("Keyslot not revoked", out)

    def test_old_persistent_unbound_slot_still_lists_and_removes(self):
        """A pre-existing bind=none, persistent slot (no longer creatable from the CLI) still
        opens the Luggage (see _tpm_session), shows in `key list` and is removable by
        `key remove <slot_id>` - including as this session's own slot, with no re-auth needed."""
        with self._tpm_session() as (password, path, lug):
            main = Main(luggage=lug)
            out, _ = self._run(main, "key list")
            self.assertIn("bind none, persistent", out)
            self.assertIn("Summary: 2 (1 passphrase, 1 tpm2 (TPM)).", out)
            tpm_slot = self._tpm_slots(lug)[0]["slot_id"]
            out, mocks = self._run(main, f"key remove {tpm_slot}", prompt="unused",
                                   getpass=[bytearray(b"never asked")])
            self.assertIn("Revoked keyslot", out)
            mocks[1].assert_not_called()
            self.assertEqual([s["type"] for s in lug.list_keyslots()], ["passphrase"])


# --- Review additions: daemon concurrency regressions --------------------------------------------

class _NotifyReceiver:
    """A stand-in for systemd's $NOTIFY_SOCKET: a bound AF_UNIX SOCK_DGRAM socket."""

    def __init__(self, directory):
        self.path = os.path.join(directory, "notify")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.bind(self.path)
        self.sock.settimeout(15)

    def expect(self, message: bytes):
        data, _ = self.sock.recvfrom(1024)
        return data == message, data

    def close(self):
        self.sock.close()


class TestServerConcurrency(unittest.TestCase):
    """Regressions for the daemon bugs found in review, each reproduced live before fixing."""

    def setUp(self):
        self._env_patch = unittest.mock.patch.dict(os.environ, {
            "CRYPTOLUGGAGE_TPMD_TOOLDIR": _FAKE_TPM2_DIR,
        })
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)
        self.sock_dir = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.sock_dir, ignore_errors=True))

    def _start(self, idle_timeout, ready_notify=False):
        sock_path = os.path.join(self.sock_dir, f"tpmd-{secrets_hex()}.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(sock_path)
        listener.listen(server.SOCKET_BACKLOG)
        thread = threading.Thread(
            target=server.serve_forever, args=(listener,),
            kwargs={"idle_timeout": idle_timeout, "ready_notify": ready_notify}, daemon=True)
        thread.start()
        return sock_path, thread

    @staticmethod
    def _call(sock_path, msg, timeout=10):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(sock_path)
            sock.sendall(protocol.pack_frame(msg))
            prefix = sock.recv(4)
            if not prefix:
                return "EOF"
            length = int.from_bytes(prefix, "big")
            body = b""
            while len(body) < length:
                body += sock.recv(length - len(body))
            return json.loads(body.decode())
        finally:
            sock.close()

    def test_unhashable_request_fields_are_bad_request_and_do_not_leak_the_slot(self):
        """A list/dict where a string is expected used to raise TypeError out of
        validate_request (`[...] in frozenset`), killing the reader thread with the in-flight
        slot leaked AND the connection never answered - two such frames locked the uid out of
        the daemon (rate_limited) for its whole lifetime, with each crafted client hanging until
        its own timeout."""
        sock_path, thread = self._start(idle_timeout=30)
        pt = base64.b64encode(b"x" * 32).decode()
        crafted = [
            {"v": 1, "op": "seal", "profile": ["pcr"], "auth_secret": "aa" * 32, "plaintext": pt},
            {"v": 1, "op": "seal", "profile": "pcr", "pcrs": ["sha256:0"],
             "auth_secret": "aa" * 32, "plaintext": pt},
            {"v": 1, "op": "seal", "profile": {"a": 1}, "auth_secret": "aa" * 32, "plaintext": pt},
            {"v": 1, "op": ["hello"]},
            {"v": 1, "op": "unseal", "auth_secret": "aa" * 32, "container": {
                "v": 1, "t": "tpm2-sealed",
                "primary": {"hierarchy": "o", "template": protocol.PRIMARY_TEMPLATE,
                            "name_alg": "sha256", "attributes": protocol.PRIMARY_ATTRIBUTES},
                "object": {"name_alg": "sha256", "attributes": protocol.OBJECT_ATTRIBUTES_PCR},
                "policy": ["pcr", "authvalue"], "pcrs": ["sha256:0,1,2,3"],
                "pub": "AA==", "priv": "AA=="}},
        ]
        for msg in crafted:
            resp = self._call(sock_path, msg, timeout=5)
            self.assertIsInstance(resp, dict, f"no answer for {msg!r}")
            self.assertEqual(resp["error"], "bad_request", msg)
        resp = self._call(sock_path, {"v": 1, "op": "hello"})
        self.assertTrue(resp["ok"], resp)

    def test_idle_exit_still_happens_after_a_connection_was_served(self):
        """`listener.settimeout(None)` after setblocking(False) re-enabled blocking mode, so the
        accept loop blocked forever after the first connection: no idle exit, no stuck guard,
        ever again. The pre-existing idle-exit test only passed because it never connected."""
        sock_path, thread = self._start(idle_timeout=1.5)
        self.assertTrue(self._call(sock_path, {"v": 1, "op": "hello"})["ok"])
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive(), "daemon did not idle-exit after serving a request")

    def test_idle_exit_waits_for_an_executing_job(self):
        """Idle exit used to check only the queue, not the job the worker had already
        dequeued: a chain still executing when the idle deadline passed was abandoned (its
        response died with the process)."""
        real_probe = tpm_ops.probe

        def slow_probe():
            time.sleep(2.5)
            return real_probe()

        with unittest.mock.patch.object(tpm_ops, "probe", slow_probe):
            sock_path, thread = self._start(idle_timeout=0.5)
            started = time.monotonic()
            resp = self._call(sock_path, {"v": 1, "op": "hello"}, timeout=15)
            self.assertIsInstance(resp, dict, "response lost: daemon exited mid-job")
            self.assertTrue(resp["ok"])
            self.assertGreaterEqual(time.monotonic() - started, 2.0)
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())

    def test_handler_exception_is_answered_as_internal_and_worker_survives(self):
        sock_path, thread = self._start(idle_timeout=30)
        with unittest.mock.patch.object(server, "_handle_hello",
                                        side_effect=RuntimeError("boom")):
            resp = self._call(sock_path, {"v": 1, "op": "hello"})
            self.assertEqual(resp["error"], "internal")
            self.assertNotIn("boom", json.dumps(resp))
        resp = self._call(sock_path, {"v": 1, "op": "hello"})
        self.assertTrue(resp["ok"])

    def test_tpm_ops_error_is_answered_as_tpm_refused_and_logged_with_the_reason(self):
        """A real tpm2-tools chain failure (device absent, wrong auth, locked out, ...) is
        never explained to the client (the closed 'tpm_refused' code only) - but it used to be
        silent server-side too, undiagnosable from the journal (found live: a daemon-sandboxing
        bug that first surfaced as an opaque 'internal' error, fixed separately, then surfaced a
        second, equally opaque 'tpm_refused' with nothing to go on)."""
        sock_path, thread = self._start(idle_timeout=30)
        buf = io.StringIO()
        with unittest.mock.patch.object(
                server, "_handle_seal",
                side_effect=tpm_ops.TpmOpsError("tpm2_createprimary exited 1: no such device")), \
                contextlib.redirect_stderr(buf):
            resp = self._call(sock_path, {
                "v": 1, "op": "seal", "profile": "unbound", "auth_secret": "aa" * 32,
                "plaintext": base64.b64encode(b"x" * 32).decode()})
        self.assertEqual(resp["error"], "tpm_refused")
        self.assertNotIn("no such device", json.dumps(resp))
        self.assertIn("'seal' refused", buf.getvalue())
        self.assertIn("no such device", buf.getvalue())

    def test_ready_and_stopping_notify_datagrams(self):
        notify = _NotifyReceiver(self.sock_dir)
        self.addCleanup(notify.close)
        with unittest.mock.patch.dict(os.environ, {"NOTIFY_SOCKET": notify.path}):
            sock_path, thread = self._start(idle_timeout=1.0, ready_notify=True)
            ok, data = notify.expect(b"READY=1")
            self.assertTrue(ok, data)
            self.assertTrue(self._call(sock_path, {"v": 1, "op": "hello"})["ok"])
            ok, data = notify.expect(b"STOPPING=1")
            self.assertTrue(ok, data)
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())

    def test_abandoned_client_is_dropped_before_dispatch_but_a_waiting_one_is_served(self):
        sock_path, thread = self._start(idle_timeout=30)
        gone = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        gone.connect(sock_path)
        gone.sendall(protocol.pack_frame({"v": 1, "op": "hello"}))
        gone.close()  # hangs up before the worker gets to it
        resp = self._call(sock_path, {"v": 1, "op": "hello"})
        self.assertTrue(resp["ok"])

    def test_error_responses_only_use_closed_error_codes(self):
        sock_path, thread = self._start(idle_timeout=30)
        for msg in ({"v": 1, "op": "x"}, {"v": 7, "op": "hello"}, {"v": "1", "op": "hello"}):
            resp = self._call(sock_path, msg)
            self.assertFalse(resp["ok"])
            self.assertIn(resp["error"], protocol.ERROR_CODES)


def secrets_hex():
    import secrets
    return secrets.token_hex(4)


class TestInstalledLayoutLaunch(unittest.TestCase):
    """ROADMAP.md's `python3 -I` bug: launch the INSTALLED-layout payload (tpmd.py + siblings
    in a flat directory, no cryptoluggage package importable) under `python3 -I -B -P` with a
    faked LISTEN_FDS/LISTEN_PID/NOTIFY_SOCKET, and require the READY=1 datagram, a real hello
    answer over the inherited fd-3 listener, then STOPPING=1 and a clean exit at idle. Touches
    no privileged resource: a temp dir, a socketpair-equivalent listener, the fake tpm2-tools."""

    def test_payload_starts_under_isolated_python_and_answers_hello(self):
        layout = tempfile.mkdtemp(prefix="cl-tpmd-layout-")
        self.addCleanup(shutil.rmtree, layout, True)
        for installed_name, source_name in units._PAYLOAD_SOURCE_FILES.items():
            shutil.copy(os.path.join(units._HERE, source_name),
                        os.path.join(layout, installed_name))
        sock_path = os.path.join(layout, "s")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(sock_path)
        listener.listen(8)
        self.addCleanup(listener.close)
        notify = _NotifyReceiver(layout)
        self.addCleanup(notify.close)
        env = {
            "LISTEN_FDS": "1", "NOTIFY_SOCKET": notify.path,
            "CRYPTOLUGGAGE_TPMD_TOOLDIR": _FAKE_TPM2_DIR,
            # the daemon stops this many seconds after its READY if nobody has connected: a slow machine (CI) can take longer
            # than 1 s from READY to the client's connect, so it is 5 (STOPPING=1 below then takes 5 s, not 1)
            "CRYPTOLUGGAGE_TPMD_IDLE_TIMEOUT": "5",
        }
        fd = listener.fileno()
        # LISTEN_PID must equal the daemon's own pid and the listener must be fd 3: a tiny
        # launcher sets both (dup onto 3, inheritable; LISTEN_PID from its own pid) and then
        # execv()s the isolated interpreter - same pid, the exact picture systemd presents.
        # Not a preexec_fn dup2 (close_fds=True closes every fd outside pass_fds AFTER
        # preexec_fn, undoing it) and not an sh `3<&N` (dash only accepts a single-digit N).
        launcher = (
            "import os, sys\n"
            "os.dup2(int(sys.argv[1]), 3)\n"
            "os.set_inheritable(3, True)\n"
            "os.environ['LISTEN_PID'] = str(os.getpid())\n"
            "os.execv(sys.argv[2], [sys.argv[2], '-I', '-B', '-P', sys.argv[3]])\n")
        proc = subprocess.Popen(
            [sys.executable, "-c", launcher, str(fd), sys.executable,
             os.path.join(layout, "tpmd.py")],
            env=env, pass_fds=(fd,), close_fds=True, stderr=subprocess.PIPE)
        try:
            ok, data = notify.expect(b"READY=1")
            self.assertTrue(ok, data)
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(15)
            client.connect(sock_path)
            client.sendall(protocol.pack_frame({"v": 1, "op": "hello"}))
            prefix = client.recv(4)
            length = int.from_bytes(prefix, "big")
            body = b""
            while len(body) < length:
                body += client.recv(length - len(body))
            client.close()
            resp = json.loads(body.decode())
            self.assertTrue(resp["ok"], resp)
            self.assertTrue(resp["tpm_reachable"])
            ok, data = notify.expect(b"STOPPING=1")
            self.assertTrue(ok, data)
            self.assertEqual(proc.wait(timeout=15), 0)
        finally:
            if proc.poll() is None:
                proc.kill()
            stderr = proc.stderr.read().decode("utf-8", "replace")
            proc.stderr.close()
        self.assertNotIn("Traceback", stderr, stderr)
        self.assertNotIn("ModuleNotFoundError", stderr, stderr)


# --- Review additions: argv shapes, request fuzz ---------------------------------------------

_ARGV_TMP_PATH = r"/cl-tpm-[^/\s]+/"
_ARGV_PATH_RES = {name: re.compile(rf"^\S*{_ARGV_TMP_PATH}{re.escape(name)}$") for name in (
    "primary.ctx", "sealed.pub", "sealed.priv", "obj.ctx", "session.ctx", "policy.digest",
    "auth")}


class TestArgvShapes(FakeTpmTestCase):
    """Every argv that ever reaches subprocess is drawn from the fixed shapes below, whatever
    the (fuzzed) secrets/plaintexts/profiles were - ROADMAP.md's argv-fuzz test."""

    _P = _ARGV_PATH_RES
    _FILE_AUTH = re.compile(rf"^file:\S*{_ARGV_TMP_PATH}auth$")
    _SESSION_AUTH = re.compile(
        rf"^session:\S*{_ARGV_TMP_PATH}session\.ctx\+file:\S*{_ARGV_TMP_PATH}auth$")

    def _shapes(self):
        P = self._P
        lit = lambda s: re.compile("^" + re.escape(s) + "$")  # noqa: E731
        pcrs = re.compile("^(" + "|".join(re.escape(x) for x in protocol.ALLOWED_PCRS) + ")$")
        return {
            "tpm2_createprimary": [[lit("-C"), lit("o"), lit("-G"), lit(protocol.PRIMARY_TEMPLATE),
                                    lit("-g"), lit("sha256"), lit("-a"),
                                    lit(protocol.PRIMARY_ATTRIBUTES), lit("-c"), P["primary.ctx"]]],
            "tpm2_create": [
                [lit("-C"), P["primary.ctx"], lit("-g"), lit("sha256"), lit("-u"), P["sealed.pub"],
                 lit("-r"), P["sealed.priv"], lit("-i"), lit("-"), lit("-p"), self._FILE_AUTH,
                 lit("-a"), lit(protocol.OBJECT_ATTRIBUTES_UNBOUND)],
                [lit("-C"), P["primary.ctx"], lit("-g"), lit("sha256"), lit("-u"), P["sealed.pub"],
                 lit("-r"), P["sealed.priv"], lit("-i"), lit("-"), lit("-p"), self._FILE_AUTH,
                 lit("-L"), P["policy.digest"], lit("-a"), lit(protocol.OBJECT_ATTRIBUTES_PCR)],
            ],
            "tpm2_load": [[lit("-C"), P["primary.ctx"], lit("-u"), P["sealed.pub"], lit("-r"),
                           P["sealed.priv"], lit("-c"), P["obj.ctx"]]],
            "tpm2_unseal": [[lit("-c"), P["obj.ctx"], lit("-p"), self._FILE_AUTH],
                            [lit("-c"), P["obj.ctx"], lit("-p"), self._SESSION_AUTH]],
            "tpm2_startauthsession": [[lit("-S"), P["session.ctx"]],
                                      [lit("--policy-session"), lit("-S"), P["session.ctx"]]],
            "tpm2_policypcr": [[lit("-S"), P["session.ctx"], lit("-l"), pcrs]],
            "tpm2_policyauthvalue": [[lit("-S"), P["session.ctx"]],
                                     [lit("-S"), P["session.ctx"], lit("-L"), P["policy.digest"]]],
            "tpm2_flushcontext": [[P["session.ctx"]]],
        }

    def _assert_shape(self, argv, shapes):
        tool = os.path.basename(argv[0])
        self.assertEqual(os.path.dirname(argv[0]), _FAKE_TPM2_DIR)
        self.assertIn(tool, tpm_ops._TOOLS)
        for shape in shapes[tool]:
            if len(shape) == len(argv) - 1 and all(
                    rx.match(arg) for rx, arg in zip(shape, argv[1:])):
                return
        self.fail(f"argv not in the fixed shapes: {argv!r}")

    def test_every_argv_matches_a_fixed_shape_under_fuzzed_inputs(self):
        import random
        shapes = self._shapes()
        seen = []
        rng = random.Random(1234)
        with _spy_on_tool_argvs(seen):
            for _ in range(6):
                auth = bytes([rng.randrange(256) for _ in range(31)] + [rng.randrange(1, 256)]).hex()
                pt = bytes(rng.randrange(256) for _ in range(rng.choice([1, 32, 128])))
                container = tpm_ops.seal_unbound(auth, pt)
                self.assertEqual(tpm_ops.unseal(container, auth), pt)
                for pcrs in sorted(protocol.ALLOWED_PCRS):
                    container = tpm_ops.seal_pcr(pcrs, auth, pt)
                    self.assertEqual(tpm_ops.unseal(container, auth), pt)
                    with self.assertRaises(tpm_ops.TpmOpsError):
                        tpm_ops.unseal(container, "bb" * 32)
        self.assertGreater(len(seen), 50)
        for argv in seen:
            self._assert_shape(argv, shapes)
        tools_seen = {os.path.basename(a[0]) for a in seen}
        self.assertEqual(tools_seen, set(tpm_ops._TOOLS))

    def test_validate_request_only_ever_raises_protocol_error(self):
        import random
        rng = random.Random(99)
        junk = [None, True, False, 0, 1, -1, 2 ** 40, 1.5, "", "x", "sha256:0,1,2,3", "pcr",
                "unbound", [], ["pcr"], {}, {"a": 1}, b"".decode(), "A" * 5000, "aa" * 32]
        pt = base64.b64encode(b"x" * 32).decode()
        base_msgs = [
            {"v": 1, "op": "hello"},
            {"v": 1, "op": "seal", "profile": "unbound", "auth_secret": "aa" * 32, "plaintext": pt},
            {"v": 1, "op": "seal", "profile": "pcr", "pcrs": protocol.PCR_OS,
             "auth_secret": "aa" * 32, "plaintext": pt},
        ]
        fields = ["v", "op", "profile", "pcrs", "auth_secret", "plaintext", "container"]
        for _ in range(3000):
            msg = dict(rng.choice(base_msgs))
            for _k in range(rng.randrange(1, 4)):
                msg[rng.choice(fields)] = rng.choice(junk)
            try:
                protocol.validate_request(msg)
            except protocol.ProtocolError:
                pass
        for _ in range(3000):
            container = {
                "v": 1, "t": "tpm2-sealed",
                "primary": {"hierarchy": "o", "template": protocol.PRIMARY_TEMPLATE,
                            "name_alg": "sha256", "attributes": protocol.PRIMARY_ATTRIBUTES},
                "object": {"name_alg": "sha256", "attributes": protocol.OBJECT_ATTRIBUTES_PCR},
                "policy": ["pcr", "authvalue"], "pcrs": protocol.PCR_MACHINE,
                "pub": "AA==", "priv": "AA==",
            }
            target = rng.choice([container, container["primary"], container["object"]])
            target[rng.choice(list(target.keys()))] = rng.choice(junk)
            try:
                protocol.validate_container(container)
            except protocol.ProtocolError:
                pass


# --- Review additions: tpm_ops auth value / deadlines ----------------------------------------

class TestTpmOpsAuthValueAndDeadlines(FakeTpmTestCase):
    def test_auth_file_holds_the_32_raw_bytes_not_64_hex_characters(self):
        """A sha256-nameAlg object's authValue is capped at 32 bytes by every real TPM
        (TPM2_Create -> TPM_RC_SIZE): writing the 64-character hex string verbatim (as the
        first implementation did) would have failed every real seal while passing the fake."""
        auth = "0f" * 31 + "a5"
        written = []
        real_write = tpm_ops._write_auth_file

        def spying_write(dir_path, auth_secret_hex):
            path = real_write(dir_path, auth_secret_hex)
            with open(path, "rb") as f:
                written.append(f.read())
            return path

        with unittest.mock.patch.object(tpm_ops, "_write_auth_file", spying_write):
            container = tpm_ops.seal_unbound(auth, b"k" * 32)
            tpm_ops.unseal(container, auth)
        self.assertEqual(len(written), 2)
        for content in written:
            self.assertEqual(content, bytes.fromhex(auth))
            self.assertEqual(len(content), tpm_ops.AUTH_VALUE_BYTES)

    def test_fake_tpm_refuses_an_oversized_auth_value(self):
        """The fake models the cap, so the regression above would fail the no-hardware suite."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        subprocess.run([os.path.join(_FAKE_TPM2_DIR, "tpm2_createprimary"), "-C", "o", "-G",
                        protocol.PRIMARY_TEMPLATE, "-g", "sha256", "-a",
                        protocol.PRIMARY_ATTRIBUTES, "-c", os.path.join(tmp, "p.ctx")],
                       check=True)
        with open(os.path.join(tmp, "auth"), "wb") as f:
            f.write(b"aa" * 32)  # 64 ASCII bytes: what the old code wrote
        result = subprocess.run(
            [os.path.join(_FAKE_TPM2_DIR, "tpm2_create"), "-C", os.path.join(tmp, "p.ctx"),
             "-g", "sha256", "-u", os.path.join(tmp, "u"), "-r", os.path.join(tmp, "r"),
             "-i", "-", "-p", "file:" + os.path.join(tmp, "auth"), "-a",
             protocol.OBJECT_ATTRIBUTES_UNBOUND], input=b"k" * 32, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"TPM_RC_SIZE", result.stderr)

    def test_generated_auth_secret_is_64_hex_with_nonzero_last_byte(self):
        for _ in range(200):
            hex_value = Tpm2Factor._new_auth_secret_hex()
            self.assertRegex(hex_value, r"^[0-9a-f]{64}$")
            self.assertNotEqual(bytes.fromhex(hex_value)[-1], 0)

    def test_tool_timeout_raises_timeout_and_kills_the_whole_process_group(self):
        tooldir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tooldir, True)
        child_pid_file = os.path.join(tooldir, "child.pid")
        tool = os.path.join(tooldir, "tpm2_createprimary")
        with open(tool, "w") as f:
            f.write("#!/bin/sh\nsleep 30 &\necho $! > " + shlex.quote(child_pid_file)
                    + "\nwait\n")
        os.chmod(tool, 0o755)
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPMD_TOOLDIR": tooldir}):
            started = time.monotonic()
            with self.assertRaises(tpm_ops.TpmOpsTimeout):
                tpm_ops._run("tpm2_createprimary", [], tpm_ops._Deadline(0.5))
            self.assertLess(time.monotonic() - started, 5)
        with open(child_pid_file) as f:
            child_pid = int(f.read().strip())
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            self.fail("the tool's own background child survived the deadline kill")

    def test_chain_shares_one_per_request_deadline(self):
        """Seven sequential 30s subprocess timeouts are not a 20s request: the budget is per
        request, so the daemon's stuck guard ('per-request deadline + margin') is honest."""
        calls = []
        real_popen = subprocess.Popen

        def spying_popen(argv, *a, **kw):
            calls.append(time.monotonic())
            return real_popen(argv, *a, **kw)

        with unittest.mock.patch("subprocess.Popen", side_effect=spying_popen), \
                unittest.mock.patch.object(tpm_ops, "UNSEAL_DEADLINE_S", 0.0):
            container = tpm_ops.seal_unbound("aa" * 32, b"k" * 32)
            with self.assertRaises(tpm_ops.TpmOpsTimeout):
                tpm_ops.unseal(container, "aa" * 32)


# --- Review additions: units.py / installer ---------------------------------------------------

class TestUnitsHardening(unittest.TestCase):
    _REQUIRED_SERVICE_LINES = [
        "Type=notify", "NotifyAccess=main",
        f"ExecStart=/usr/bin/python3 -I -B {units.INSTALL_DIR}/tpmd.py",
        f"User={units.DAEMON_USER}", "SupplementaryGroups=tss",
        "CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes",
        "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
        f"RuntimeDirectory={units.RUNTIME_DIR_NAME}", "RuntimeDirectoryMode=0700",
        "DeviceAllow=/dev/tpmrm0 rw", "RestrictAddressFamilies=AF_UNIX",
        "RestrictNamespaces=yes", "LimitCORE=0", "SystemCallFilter=@system-service",
        "SystemCallFilter=~@privileged @resources @mount @reboot @swap @raw-io",
        "Requires=cryptoluggage-tpmd.socket", "After=cryptoluggage-tpmd.socket",
    ]
    _REQUIRED_SOCKET_LINES = [
        f"ListenStream={units.SOCKET_PATH}", "SocketMode=0660", "SocketUser=root",
        f"SocketGroup={units.CLIENT_GROUP}", "RemoveOnStop=yes", "Accept=no",
        "WantedBy=sockets.target",
    ]

    def test_every_hardening_directive_is_pinned_in_the_generated_units(self):
        rendered = units.render_units("testuser", "tss")
        service_lines = rendered["cryptoluggage-tpmd.service"].splitlines()
        for line in self._REQUIRED_SERVICE_LINES:
            self.assertIn(line, service_lines, f"missing directive: {line}")
        self.assertEqual([l for l in service_lines if l.startswith("DeviceAllow=")],
                         ["DeviceAllow=/dev/tpmrm0 rw"])
        self.assertNotIn("ProtectClock=yes", service_lines)  # would imply a char-rtc allow
        socket_lines = rendered["cryptoluggage-tpmd.socket"].splitlines()
        for line in self._REQUIRED_SOCKET_LINES:
            self.assertIn(line, socket_lines, f"missing directive: {line}")
        self.assertNotIn("ListenStream=@", "\n".join(socket_lines))  # never abstract namespace

    def test_generated_unit_never_sets_the_test_injection_overrides(self):
        service = units.render_units("testuser", "tss")["cryptoluggage-tpmd.service"]
        for var in ("CRYPTOLUGGAGE_TPMD_TOOLDIR", "CRYPTOLUGGAGE_TPMD_TCTI",
                    "CRYPTOLUGGAGE_TPM_BACKEND", "PATH="):
            self.assertNotIn(var, service)
        self.assertEqual(
            [l for l in service.splitlines() if l.startswith("Environment=")],
            ["Environment=CRYPTOLUGGAGE_TPMD_IDLE_TIMEOUT=30",
             "Environment=CRYPTOLUGGAGE_TPMD_TOKEN_BUCKET_BURST=60",
             "Environment=CRYPTOLUGGAGE_TPMD_TOKEN_BUCKET_REFILL_PER_S=5.0",
             "Environment=CRYPTOLUGGAGE_TPMD_IN_FLIGHT_CAP_PER_UID=4",
             f"Environment=CRYPTOLUGGAGE_RUNTIME_DIR={units.RUNTIME_DIR}",
             f"Environment=CRYPTOLUGGAGE_TPMD_PAYLOAD_SHA256={units.payload_sha256()}"])

    def test_private_tmp_is_a_boolean_every_systemd_parses(self):
        """systemd 255 (Ubuntu 24.04) logs 'Failed to parse boolean value' for
        PrivateTmp=disconnected (needs >= 256) and drops the sandboxing; the scratch dir is the
        RuntimeDirectory anyway, so plain yes is enough."""
        service = units.render_units("testuser", "tss")["cryptoluggage-tpmd.service"]
        self.assertIn("PrivateTmp=yes", service.splitlines())
        self.assertNotIn("disconnected", service)

    def test_runtime_dir_never_falls_back_to_a_sandboxed_tmp(self):
        """Regression for the dev-laptop bug (NOTE-tpmd-hello-internal-error.md): with
        ProtectSystem=strict and a systemd < 256 that ignores PrivateTmp=disconnected (the old value), /tmp is
        read-only inside the daemon, so CRYPTOLUGGAGE_RUNTIME_DIR (backed by RuntimeDirectory=,
        which every systemd version honours) must be set unconditionally - the daemon must never
        depend on tempfile.gettempdir() actually being writable."""
        service = units.render_units("testuser", "tss")["cryptoluggage-tpmd.service"]
        self.assertIn(f"Environment=CRYPTOLUGGAGE_RUNTIME_DIR={units.RUNTIME_DIR}",
                      service.splitlines())
        self.assertTrue(units.RUNTIME_DIR.startswith("/run/"))
        self.assertIn(f"RuntimeDirectory={units.RUNTIME_DIR_NAME}", service.splitlines())

    def test_sysusers_config_shape(self):
        conf = units.render_units("testuser", "tss")["cryptoluggage-tpmd.conf"].splitlines()
        self.assertEqual(conf[0].split()[:2], ["u", units.DAEMON_USER])
        self.assertIn(f"g {units.CLIENT_GROUP} -", conf)
        self.assertIn(f"m testuser {units.CLIENT_GROUP}", conf)
        self.assertFalse(any("tss" in l for l in conf), "no human/user line may mention tss")

    def test_generated_scripts_are_valid_posix_sh(self):
        if shutil.which("sh") is None:
            self.skipTest("sh not available")
        install = units.build_install_script("testuser", "tss")
        uninstall = units.build_uninstall_script()
        bootstrap = units.build_root_bootstrap(install)[3] + "\n"
        for name, text in (("install", install), ("uninstall", uninstall),
                           ("bootstrap", bootstrap)):
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
                f.write(text)
                path = f.name
            try:
                result = subprocess.run(["sh", "-n", path], capture_output=True)
                self.assertEqual(result.returncode, 0, f"{name}: {result.stderr.decode()}")
            finally:
                os.remove(path)

    def test_install_script_pins_umask_and_directory_mode(self):
        script = units.build_install_script("testuser", "tss").splitlines()
        self.assertIn("umask 022", script)
        self.assertIn(f"install -d -m 0755 {units.INSTALL_DIR}", script)
        self.assertFalse(any(l.startswith("mkdir") for l in script))
        # every payload/unit file is installed with an explicit mode, only into fixed locations
        install_lines = [l for l in script if l.startswith("install -m ")]
        self.assertEqual(len(install_lines), 6)
        for line in install_lines:
            dest = line.split()[-1]
            self.assertTrue(dest.startswith((units.INSTALL_DIR + "/", "/etc/systemd/system/",
                                             "/etc/sysusers.d/")), dest)

    def test_each_heredoc_is_hash_checked_before_its_install_line(self):
        script = units.build_install_script("testuser", "tss").splitlines()
        for i, line in enumerate(script):
            if line.startswith("install -m "):
                var = line.split()[3].strip('"')
                # IMMEDIATELY preceded by its own hash check - no line in between.
                self.assertTrue(script[i - 1].startswith("echo '"), script[i - 1])
                self.assertIn(f'"{var}" | sha256sum -c -', script[i - 1])
                self.assertIn("exit 1", script[i - 1])

    def test_heredoc_delimiters_never_occur_in_their_payload(self):
        script = units.build_install_script("testuser", "tss")
        delimiters = re.findall(r"<<'(CL_TPMD_[0-9A-F]{32})'", script)
        self.assertEqual(len(delimiters), 6)
        self.assertEqual(len(set(delimiters)), 6)
        for delimiter in delimiters:
            self.assertEqual(script.count(delimiter), 2, "delimiter must appear exactly twice")
        # A delimiter that collides with the payload is regenerated, never used.
        colliding = "CL_TPMD_" + "A" * 32
        payload = units._read_payload_files()["tpmd.py"].decode("utf-8")
        with unittest.mock.patch.object(units, "_read_payload_files", return_value={
                "tpmd.py": (payload + colliding + "\n").encode("utf-8"),
                "protocol.py": b"x = 1\n", "tpm_ops.py": b"y = 2\n"}), \
                unittest.mock.patch.object(units.secrets, "token_hex",
                                           side_effect=["a" * 32, "b" * 32] + ["c" * 32] * 20):
            script = units.build_install_script("testuser", "tss")
        self.assertNotIn(f"<<'{colliding}'", script)
        self.assertIn(colliding, script)  # still embedded as payload content, harmlessly

    def test_every_root_run_text_pins_the_path_before_running_anything(self):
        """Core F8: not every sudo configuration resets PATH, and the scripts call programs by name."""
        line = "PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH"
        install = units.build_install_script("testuser", "tss", ["apt-get", "install", "-y", "tpm2-tools"])
        for script in (install, units.build_uninstall_script()):
            self.assertEqual(script.splitlines()[:3], ["#!/bin/sh", "set -eu", line])
            self.assertEqual(script.splitlines().count(line), 1)
        self.assertTrue(units.build_root_bootstrap(install)[3].startswith(f"set -eu; {line}; "))

    _STOP = "systemctl stop cryptoluggage-tpmd.socket cryptoluggage-tpmd.service 2>/dev/null || true"

    def test_a_reinstall_replaces_a_running_daemon(self):
        """Core F8 and re-review R2: both units are stopped (together, so the socket cannot revive the old daemon)
        before the first file is installed, and the socket is started once the new files and units are in place."""
        script = units.build_install_script("testuser", "tss").splitlines()
        after = ["systemctl daemon-reload", "systemctl enable cryptoluggage-tpmd.socket",
                 "systemctl start cryptoluggage-tpmd.socket"]
        self.assertEqual([l for l in script if l.startswith("systemctl ")], [self._STOP] + after)
        installs = [i for i, l in enumerate(script) if l.startswith("install -m ")]
        self.assertLess(script.index(self._STOP), installs[0])
        self.assertGreater(script.index(after[0]), installs[-1])

    def test_nothing_is_installed_while_the_old_broker_is_still_active(self):
        """Re-review R2: the stop may fail (a first install has nothing to stop), so what is checked is the result."""
        script = units.build_install_script("testuser", "tss").splitlines()
        stop = script.index(self._STOP)
        self.assertEqual(
            script[stop + 1],
            "if systemctl is-active --quiet cryptoluggage-tpmd.socket cryptoluggage-tpmd.service; then")
        self.assertEqual(script[stop + 3].strip(), "exit 1")
        self.assertEqual(script[stop + 4], "fi")

    def test_the_failure_report_says_one_thing_about_the_files(self):
        """Second review F4: never both that no file was changed and that they may be partly old and partly new."""
        script = units.build_install_script("testuser", "tss")
        lines = script.splitlines()
        # The flag goes up only once the broker is known to be stopped, right before the first file is replaced.
        up = [i for i, l in enumerate(lines) if l.startswith("FILES_MAY_BE_MIXED=yes")]
        self.assertEqual(len(up), 1)
        self.assertEqual(lines[up[0] - 1], "fi")
        self.assertLess(lines.index(self._STOP), up[0])
        self.assertLess(up[0], min(i for i, l in enumerate(lines) if l.startswith("install -m ")))
        self.assertLess(lines.index("FILES_MAY_BE_MIXED=no"), lines.index("trap report_failure EXIT"))
        # The two statements are the two branches of one test of that flag, and nothing else says either.
        handler = [l.strip() for l in lines[lines.index("report_failure() {"):lines.index("trap report_failure EXIT")]]
        test = handler.index('if [ "$FILES_MAY_BE_MIXED" = yes ]; then')
        self.assertIn("partly old and partly new", handler[test + 1])
        self.assertEqual(handler[test + 2], "else")
        self.assertIn("None of the broker's files were changed.", handler[test + 3])
        self.assertEqual(handler[test + 4], "fi")
        own_text = "\n".join(l for l in lines if l.strip().startswith("echo \""))
        self.assertEqual(own_text.lower().count("were changed"), 1)
        self.assertEqual(own_text.count("partly old and partly new"), 1)

    def test_a_failure_after_the_stop_does_not_leave_the_socket_down_silently(self):
        """Re-review R2. The script is never run here: this pins where the handler is armed and what it does."""
        script = units.build_install_script("testuser", "tss", ["apt-get", "install", "-y", "tpm2-tools"])
        lines = script.splitlines()
        # Asked before the stop, and the handler is armed before it too.
        was_active = "if systemctl is-active --quiet cryptoluggage-tpmd.socket; then SOCKET_WAS_ACTIVE=yes; fi"
        for earlier in ("SOCKET_WAS_ACTIVE=no", was_active, "trap report_failure EXIT"):
            self.assertLess(lines.index(earlier), lines.index(self._STOP), earlier)
        # A failing package installation happens while the broker is still untouched.
        self.assertLess(lines.index("apt-get install -y tpm2-tools"), lines.index("SOCKET_WAS_ACTIVE=no"))
        # An interrupted run goes through the same handler.
        for signal_line in ("trap 'exit 129' HUP", "trap 'exit 130' INT", "trap 'exit 143' TERM"):
            self.assertIn(signal_line, lines)
        handler = script[script.index("report_failure() {"):script.index("\n}\n")]
        # Nothing in the handler, not even a message that cannot be written, may stop it before the socket is restarted.
        self.assertLess(handler.index("set +e"), handler.index("echo "))
        self.assertLess(handler.index('if [ "$SOCKET_WAS_ACTIVE" = yes ]'),
                        handler.index("systemctl start cryptoluggage-tpmd.socket || true"))
        self.assertLess(handler.index("systemctl start cryptoluggage-tpmd.socket || true"),
                        handler.index("WARNING: the broker socket is NOT running"))
        for text in ("installation FAILED", "run 'cl tpm install' again", 'exit "$status"'):
            self.assertIn(text, handler)
        # Nothing later replaces or removes the handler.
        self.assertEqual([l.strip() for l in lines if l.strip().startswith("trap ") and "EXIT" in l],
                         ["trap - EXIT", "trap report_failure EXIT"])

    def test_the_unit_carries_the_hash_of_the_embedded_payload(self):
        """Core F9."""
        base = units.payload_sha256()
        self.assertRegex(base, r"^[0-9a-f]{64}$")
        self.assertIn(f"Environment=CRYPTOLUGGAGE_TPMD_PAYLOAD_SHA256={base}\n",
                      units.build_install_script("testuser", "tss"))
        for name in units._read_payload_files():
            changed = dict(units._read_payload_files())
            changed[name] += b"# a fix\n"
            with unittest.mock.patch.object(units, "_read_payload_files", return_value=changed):
                self.assertNotEqual(units.payload_sha256(), base, name)
                self.assertIn(units.payload_sha256(), units.build_install_script("testuser", "tss"))
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPMD_PAYLOAD_SHA256": base}), \
                unittest.mock.patch.object(tpm_ops, "probe", return_value={"tpm_reachable": True}):
            self.assertEqual(server._handle_hello()["payload_sha256"], base)

    def test_tpm_info_says_when_the_installed_broker_differs(self):
        """Core F9: matching, different, empty (installed before the units carried a hash) and missing."""
        from cryptoluggage.__main__ import _tpm_status_report
        notice = "Installed broker differs from this cryptoluggage version: run `cl tpm install` again."
        for reported, differs in ((units.payload_sha256(), False), ("0" * 64, True), ("", True), (None, True)):
            class _Broker(_tpm_keyslot_mod.DaemonBackend):
                def __init__(self):
                    pass

                def hello(self):
                    reply = {"ok": True, "tpm_reachable": True, "param_encryption": False, "daemon_version": "1"}
                    if reported is not None:
                        reply["payload_sha256"] = reported
                    return reply
            with self.subTest(reported=reported), \
                    unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend", return_value=_Broker()):
                (self.assertIn if differs else self.assertNotIn)(notice, _tpm_status_report())
        direct = unittest.mock.Mock(spec=_tpm_keyslot_mod.DirectBackend)       # no broker, nothing to compare
        direct.hello.return_value = {"ok": True, "tpm_reachable": True, "param_encryption": False}
        with unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend", return_value=direct):
            self.assertNotIn(notice, _tpm_status_report())

    def test_root_bootstrap_shape(self):
        script = units.build_install_script("testuser", "tss")
        argv = units.build_root_bootstrap(script)
        self.assertEqual(argv[:3], ["/usr/bin/sudo", "/bin/sh", "-c"])
        remote = argv[3]
        digest = hashlib.sha256(script.encode("utf-8")).hexdigest()
        self.assertIn(digest, remote)
        dest = "/root/.cryptoluggage-tpm-install.sh"
        self.assertLess(remote.index("cat > " + dest), remote.index("sha256sum -c"))
        self.assertLess(remote.index("sha256sum -c"), remote.index("sh " + dest))
        self.assertIn("|| status=$?", remote)
        self.assertIn(f"rm -f {dest}", remote)
        self.assertNotIn(script, remote)  # the script travels over stdin, not argv


class TestInstallScriptCreatesItsDirectories(unittest.TestCase):
    """Regression: the first real run failed with "cannot create regular file
    '/etc/sysusers.d/cryptoluggage-tpmd.conf': No such file or directory" - Debian does not
    ship /etc/sysusers.d, and `install` does not create parent directories. Mocked tests
    could never see it; this pins the property instead: every directory the script installs
    into is created (install -d) on an earlier line."""

    def test_every_install_destination_directory_is_created_first(self):
        from cryptoluggage.tpmd import units
        script = units.build_install_script("someuser", "tss")
        created = set()
        for line in script.splitlines():
            parts = shlex.split(line) if line.startswith("install ") else []
            if not parts:
                continue
            args = [a for a in parts[1:] if not a.startswith("-")]
            if "-d" in parts:
                # `install -d -m 0755 DIR...`: every non-option, non-mode argument is a dir.
                created.update(a for a in args if a.startswith("/"))
                continue
            destination = args[-1]
            self.assertIn(
                os.path.dirname(destination), created,
                f"{destination} is installed before its directory is created")


class TestCliTpmInstallRefusals(unittest.TestCase):
    def _patches(self):
        return [
            unittest.mock.patch("subprocess.run"),
            unittest.mock.patch("cryptoluggage.tpmd.units.invoking_username",
                                return_value="testuser"),
            unittest.mock.patch("cryptoluggage.tpmd.units.device_group_name",
                                return_value="tss"),
            unittest.mock.patch("prompt_toolkit.prompt"),
        ]

    def test_refuses_to_auto_run_without_systemd_and_prints_the_script(self):
        from cryptoluggage.__main__ import _cli_tpm_install
        with contextlib.ExitStack() as stack:
            mock_run, _, _, mock_prompt = [stack.enter_context(p) for p in self._patches()]
            stack.enter_context(unittest.mock.patch("shutil.which", return_value=None))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit):
                _cli_tpm_install(print_only=False, uninstall=False)
            mock_run.assert_not_called()
            mock_prompt.assert_not_called()
        self.assertIn("Refusing to run the installer automatically", buf.getvalue())
        self.assertIn("#!/bin/sh", buf.getvalue())

    def test_refuses_to_auto_run_when_device_group_is_not_tss(self):
        from cryptoluggage.__main__ import _cli_tpm_install
        with contextlib.ExitStack() as stack:
            mock_run, _, _, mock_prompt = [stack.enter_context(p) for p in self._patches()]
            stack.enter_context(unittest.mock.patch(
                "cryptoluggage.tpmd.units.device_group_name", return_value="tpmgrp"))
            stack.enter_context(unittest.mock.patch("shutil.which", return_value="/usr/bin/x"))
            stack.enter_context(unittest.mock.patch("os.path.isdir", return_value=True))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), self.assertRaises(SystemExit):
                _cli_tpm_install(print_only=False, uninstall=False)
            mock_run.assert_not_called()
            mock_prompt.assert_not_called()
        self.assertIn("tpmgrp", buf.getvalue())


# --- Review additions: enrollment / CLI integration -----------------------------------------

class TestEnrollmentAndFallbackDetail(FakeTpmTestCase):
    @contextlib.contextmanager
    def _v2_lug(self):
        password = _random_password()
        path = _tmp_path()
        try:
            lug = Luggage._create_new_for_tests(path=path, passphrase=bytearray(password.encode()),
                                     format_version=2, kdf="pbkdf2", allow_pbkdf2=True)
            yield password, path, lug
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_precheck_allows_retrusting_when_the_matching_slot_is_dead(self):
        """find_matching_slot used to compare labels only: a 'machine' slot enrolled on ANOTHER
        machine (no local auth secret here) made `key add tpm` refuse with 'already enrolled',
        contradicting the library rule (refuse only a slot this factor CAN unseal)."""
        with self._v2_lug() as (password, path, lug):
            with lug:
                slot_id = lug.enroll_keyslot(Tpm2Factor(bind="machine"))
                self.assertEqual(Tpm2Factor(bind="machine").find_matching_slot(lug), slot_id)
                self.assertIsNone(Tpm2Factor(bind="os").find_matching_slot(lug))
                forget_local_auth_secret(lug.params.luggage_id, slot_id)
                self.assertIsNone(Tpm2Factor(bind="machine").find_matching_slot(lug))
                # ...and the library agrees: a second 'machine' slot may now be enrolled.
                second = lug.enroll_keyslot(Tpm2Factor(bind="machine"))
                self.assertNotEqual(second, slot_id)

    def test_passphrase_duplicate_check_unchanged(self):
        with self._v2_lug() as (password, path, lug):
            with lug:
                with self.assertRaises(KeyslotError):
                    lug.enroll_keyslot(PassphraseFactor(bytearray(password.encode())))
                other = lug.enroll_keyslot(PassphraseFactor(bytearray(b"another-passphrase-1")))
                self.assertIsNotNone(other)

    def test_failed_tpm_attempt_carries_the_factor_reason(self):
        with self._v2_lug() as (password, path, lug):
            with lug:
                lug.enroll_keyslot(Tpm2Factor(bind="none"))
            with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPM_BACKEND": "none"}):
                with self.assertRaises(BadPasswordOrCorruptedException) as cm:
                    Luggage(path=path, passphrase=None, try_tpm=True)
            self.assertIn("No TPM access route", cm.exception.factor_detail)
            self.assertTrue(str(cm.exception).startswith(
                "No enrolled keyslot accepted any of the given factors."))


# --- Review additions: DaemonBackend transport contract ---------------------------------------

class _ScriptedListener:
    """A stand-in daemon socket whose per-connection behaviour is scripted: each entry is
    "close" (accept then immediately close - EOF before any frame), "hang" (accept, never
    answer, close after the test) or a dict (answer with that frame)."""

    def __init__(self, script):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "s")
        self.script = list(script)
        self.connections = 0
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(8)
        self.listener.settimeout(10)
        self._held = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        for action in self.script:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            if action == "close":
                conn.close()
            elif action == "hang":
                self._held.append(conn)
            else:
                conn.settimeout(5)
                try:
                    prefix = conn.recv(4)
                    length = int.from_bytes(prefix, "big")
                    body = b""
                    while len(body) < length:
                        body += conn.recv(length - len(body))
                    conn.sendall(protocol.pack_frame(action))
                finally:
                    conn.close()

    def close(self):
        for conn in self._held:
            conn.close()
        self.listener.close()
        self.thread.join(timeout=5)
        shutil.rmtree(self.dir, ignore_errors=True)


class TestDaemonBackendContract(unittest.TestCase):
    def _backend(self, script):
        fake = _ScriptedListener(script)
        self.addCleanup(fake.close)
        return DaemonBackend(fake.path), fake

    def test_retries_exactly_once_on_eof_before_a_frame(self):
        backend, fake = self._backend(["close", {"v": 1, "ok": True, "protocol_versions": [1]}])
        self.assertTrue(backend.hello()["ok"])
        self.assertEqual(fake.connections, 2)

    def test_two_eofs_become_backend_unavailable_not_a_third_attempt(self):
        backend, fake = self._backend(["close", "close", {"v": 1, "ok": True}])
        with self.assertRaises(cryptoluggage.tpm_keyslot.Tpm2BackendUnavailable):
            backend.hello()
        time.sleep(0.2)
        self.assertEqual(fake.connections, 2)

    def test_never_retries_on_a_client_side_timeout(self):
        """A stalled daemon may be doing real chip work: retrying immediately just doubles the
        wait (ROADMAP.md's rule for the daemon's `timeout` code, applied to the socket
        timeout too). Exactly one connection, then a clean Tpm2BackendUnavailable."""
        backend, fake = self._backend(["hang", {"v": 1, "ok": True}])
        with unittest.mock.patch("cryptoluggage.tpm_keyslot._HELLO_TIMEOUT_S", 0.5):
            started = time.monotonic()
            with self.assertRaises(cryptoluggage.tpm_keyslot.Tpm2BackendUnavailable):
                backend.hello()
            self.assertLess(time.monotonic() - started, 3)
        time.sleep(0.2)
        self.assertEqual(fake.connections, 1)

    def test_never_retries_on_a_received_error_code(self):
        backend, fake = self._backend([
            {"v": 1, "ok": False, "error": "timeout", "detail": "x"}, {"v": 1, "ok": True}])
        with self.assertRaises(KeyslotError) as cm:
            backend.unseal({"v": 1}, "aa" * 32)
        self.assertIn("timeout", str(cm.exception))
        time.sleep(0.2)
        self.assertEqual(fake.connections, 1)

    def test_busy_and_rate_limited_never_leak_into_a_crash_and_name_the_reason(self):
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPMD_TOOLDIR": _FAKE_TPM2_DIR,
                                                   "CRYPTOLUGGAGE_TPM_BACKEND": "direct"}):
            master_key = os.urandom(LuggageAEAD.key_length_bytes)
            wrapped = Tpm2Factor(bind="none").wrap(master_key, "lid-busy", "sid-busy", {})
        for code in ("busy", "rate_limited", "internal"):
            backend, fake = self._backend([{"v": 1, "ok": False, "error": code, "detail": ""}])
            factor = Tpm2Factor(bind="none", backend=backend)
            self.assertIsNone(factor.unwrap(wrapped, "lid-busy", "sid-busy", {}))
            self.assertIn(code, factor.last_error)
        backend, fake = self._backend([{"v": 1, "ok": False, "error": "tpm_refused", "detail": ""}])
        factor = Tpm2Factor(bind="none", backend=backend)
        self.assertIsNone(factor.unwrap(wrapped, "lid-busy", "sid-busy", {}))
        self.assertIn("refused", factor.last_error)
        # transport failure mid-unwrap: still None + reason, never an exception
        backend, fake = self._backend(["close", "close"])
        factor = Tpm2Factor(bind="none", backend=backend)
        self.assertIsNone(factor.unwrap(wrapped, "lid-busy", "sid-busy", {}))
        self.assertIn("cryptoluggage-tpmd", factor.last_error)
        self.assertNotIn("aa" * 32, factor.last_error)

    def test_status_report_surfaces_daemon_ok_false_instead_of_a_bare_none(self):
        """Regression for NOTE-tpmd-hello-internal-error.md: `cl tpm info` used to print
        'TPM reachable: None' for a daemon-level hello() failure (ok: False has no
        'tpm_reachable' key at all) - the daemon's own error/detail must be shown instead."""
        from cryptoluggage.__main__ import _tpm_status_report
        backend, fake = self._backend(
            [{"v": 1, "ok": False, "error": "internal", "detail": "Internal error."}])
        with unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend",
                                 return_value=backend):
            report = _tpm_status_report()
        self.assertIn("Daemon error: internal (Internal error.)", report)
        self.assertNotIn("None", report)

    def test_end_to_end_through_a_live_daemon(self):
        sock_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, sock_dir, True)
        sock_path = os.path.join(sock_dir, "tpmd.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(sock_path)
        listener.listen(server.SOCKET_BACKLOG)
        with unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPMD_TOOLDIR": _FAKE_TPM2_DIR}):
            thread = threading.Thread(
                target=server.serve_forever, args=(listener,),
                kwargs={"idle_timeout": 1.0, "ready_notify": False}, daemon=True)
            thread.start()
            backend = DaemonBackend(sock_path)
            for bind in ("none", "machine", "os"):
                factor = Tpm2Factor(bind=bind, backend=backend)
                master_key = os.urandom(LuggageAEAD.key_length_bytes)
                wrapped = factor.wrap(master_key, "lid-e2e", f"sid-{bind}", {})
                # cross-backend compatibility: a daemon-sealed container unseals directly too
                self.assertEqual(
                    Tpm2Factor(bind=bind, backend=DirectBackend()).unwrap(
                        wrapped, "lid-e2e", f"sid-{bind}", {}), master_key)
                self.assertEqual(factor.unwrap(wrapped, "lid-e2e", f"sid-{bind}", {}), master_key)
                forget_local_auth_secret("lid-e2e", f"sid-{bind}")
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())

if __name__ == "__main__":
    unittest.main()


class TestTpmFailureReason(FakeTpmTestCase):
    """The unseal failure says WHY, in one short secret-free line (Tpm2Factor.failure_reason,
    BadPasswordOrCorruptedException.tpm_failure_reason)."""

    class _Backend(_tpm_keyslot_mod.Tpm2Backend):
        def __init__(self, result=None, raises=None, last_failure=None):
            self.result, self.raises, self.last_failure = result, raises, last_failure

        def unseal(self, container, auth_secret_hex=None):
            if self.raises:
                raise self.raises
            return self.result

    def _wrapped(self, bind, lid, sid):
        return Tpm2Factor(bind=bind).wrap(os.urandom(LuggageAEAD.key_length_bytes), lid, sid, {})

    def _reason(self, bind, backend, lid="lid-r", sid="sid-r"):
        wrapped = self._wrapped(bind, lid, sid)
        factor = Tpm2Factor(bind=bind, backend=backend)
        self.assertIsNone(factor.unwrap(wrapped, lid, sid, {}))
        self.assertNotIn("aa" * 8, factor.failure_reason)
        return factor.failure_reason

    def test_policy_failure_machine_bound(self):
        reason = self._reason("machine", self._Backend(result=None))
        self.assertIn("policy check failed", reason)
        self.assertIn("boot state changed", reason)

    def test_auth_failure_unbound(self):
        self.assertIn("authorization failed", self._reason("none", self._Backend(result=None)))

    def test_daemon_unreachable(self):
        reason = self._reason("none", self._Backend(raises=_tpm_keyslot_mod.Tpm2BackendUnavailable("x")))
        self.assertEqual(reason, "cryptoluggage-tpmd is not reachable")

    def test_daemon_codes(self):
        for code, fragment in (("busy", "busy"), ("rate_limited", "rate limiting"),
                               ("timeout", "timed out"), ("internal", "internal error")):
            reason = self._reason("none", self._Backend(raises=KeyslotError(
                f"cryptoluggage-tpmd did not unseal: {code} ()")))
            self.assertIn(fragment, reason)

    def test_direct_backend_classes(self):
        self.assertIn("not installed", self._reason(
            "none", self._Backend(result=None, last_failure="tool_missing")))
        self.assertIn("/dev/tpmrm0", self._reason(
            "none", self._Backend(result=None, last_failure="device")))
        self.assertIn("timed out", self._reason(
            "none", self._Backend(result=None, last_failure="timeout")))

    def test_no_local_secret(self):
        wrapped = self._wrapped("none", "lid-n", "sid-n")
        forget_local_auth_secret("lid-n", "sid-n")
        factor = Tpm2Factor(bind="none", backend=self._Backend(result=None))
        self.assertIsNone(factor.unwrap(wrapped, "lid-n", "sid-n", {}))
        self.assertIn("no local key", factor.failure_reason)

    def test_no_backend_names_the_device(self):
        factor = Tpm2Factor(bind="none")
        with unittest.mock.patch("os.path.exists", return_value=True), \
                unittest.mock.patch("os.access", return_value=False):
            self.assertIn("no access to /dev/tpmrm0", factor._unavailable_reason())
        with unittest.mock.patch("os.path.exists", return_value=False):
            self.assertIn("/dev/tpmrm0 is missing", factor._unavailable_reason())

    def test_direct_backend_classifies_ops_errors(self):
        from cryptoluggage.tpmd import tpm_ops
        backend = DirectBackend()
        for exc, kind in ((tpm_ops.TpmOpsTimeout("t"), "timeout"),
                          (tpm_ops.TpmOpsError("tpm2_load is not installed."), "tool_missing"),
                          (tpm_ops.TpmOpsError("tpm2_createprimary exited 1: Could not open /dev/tpmrm0"), "device"),
                          (tpm_ops.TpmOpsError("tpm2_unseal exited 1: policy"), None)):
            with unittest.mock.patch.object(tpm_ops, "unseal", side_effect=exc):
                self.assertIsNone(backend.unseal({}, None))
            self.assertEqual(backend.last_failure, kind)

    def test_exception_carries_reason_alongside_passphrase_failure(self):
        path = _tmp_path()
        password = _random_password()
        try:
            lug = Luggage._create_new_for_tests(path=path, passphrase=bytearray(password.encode()),
                                                format_version=2, kdf="pbkdf2", allow_pbkdf2=True)
            with lug:
                lug.enroll_keyslot(Tpm2Factor(bind="machine"))
            factor = Tpm2Factor(bind="machine", backend=self._Backend(result=None))
            with unittest.mock.patch("cryptoluggage.tpm_keyslot.Tpm2Factor", return_value=factor):
                with self.assertRaises(BadPasswordOrCorruptedException) as cm:
                    Luggage(path=path, passphrase=bytearray(b"wrong-passphrase-xx"), try_tpm=True)
            self.assertIn("policy check failed", cm.exception.tpm_failure_reason)
            text = str(cm.exception)
            self.assertTrue(text.startswith("No enrolled keyslot accepted any of the given factors."))
            self.assertIn("TPM: policy check failed", text)
        finally:
            if os.path.exists(path):
                os.remove(path)

class TestInstallDoesNotDumpScript(unittest.TestCase):
    def test_install_shows_a_hash_not_the_script_and_the_script_is_reproducible(self):
        import cryptoluggage.__main__ as main_module
        script = units.build_install_script("someone", "tss")
        self.assertEqual(script, units.build_install_script("someone", "tss"))
        out = io.StringIO()
        with unittest.mock.patch.object(units, "invoking_username", return_value="someone"), \
                unittest.mock.patch.object(units, "device_group_name", return_value="tss"), \
                unittest.mock.patch.object(main_module, "_installer_unsupported_reason", return_value=None), \
                unittest.mock.patch("prompt_toolkit.prompt", return_value="no"), \
                contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit):
                main_module._cli_tpm_install(print_only=False)
        shown = out.getvalue()
        self.assertNotIn("#!/bin/sh", shown)
        self.assertLess(len(shown.splitlines()), 60)
        printed = io.StringIO()
        with unittest.mock.patch.object(units, "invoking_username", return_value="someone"), \
                unittest.mock.patch.object(units, "device_group_name", return_value="tss"), \
                contextlib.redirect_stdout(printed):
            main_module._cli_tpm_install(print_only=True)
        self.assertIn(hashlib.sha256(printed.getvalue().encode()).hexdigest(), shown)


class TestTpm2ToolsMissing(FakeTpmTestCase):
    """tpm2-tools not installed: the reason reaches hello(), the factor, `cl tpm info`, the
    enrol message and the install note (found on a real machine)."""

    HINT = "tpm2-tools not installed: sudo apt install tpm2-tools"

    def setUp(self):
        super().setUp()
        self.empty = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.empty, True)
        patcher = unittest.mock.patch.dict(os.environ, {"CRYPTOLUGGAGE_TPMD_TOOLDIR": self.empty})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_probe_names_the_missing_tools(self):
        probe = tpm_ops.probe()
        self.assertFalse(probe["tpm_reachable"])
        self.assertTrue(probe["tools_missing"])
        self.assertEqual(probe["detail"], self.HINT)

    def test_daemon_hello_carries_detail_additively(self):
        hello = server._handle_hello()
        self.assertTrue(hello["ok"])
        self.assertFalse(hello["tpm_reachable"])
        self.assertEqual(hello["detail"], self.HINT)
        self.assertTrue(hello["tools_missing"])
        for key in ("daemon_version", "tpm2_tools_version", "profiles"):
            self.assertIn(key, hello)

    def test_daemon_unseal_answers_tpm_unavailable_with_the_hint(self):
        sent = []
        with unittest.mock.patch.object(server, "_send_response",
                                        side_effect=lambda conn, payload: sent.append(payload)), \
                unittest.mock.patch.object(server, "_close_quietly"):
            job = server._Job(None, 0, {"op": "unseal", "container": {}})
            with unittest.mock.patch.object(
                    tpm_ops, "unseal", side_effect=tpm_ops.TpmToolsMissing("x is not installed.")):
                server._process_job(job)
        self.assertEqual(sent[0]["error"], "tpm_unavailable")
        self.assertEqual(sent[0]["detail"], self.HINT)
        self.assertIn("tpm_unavailable", protocol.ERROR_CODES)

    def test_factor_reason_from_the_daemon_code(self):
        reason = Tpm2Factor._daemon_error_reason(
            f"cryptoluggage-tpmd did not unseal: tpm_unavailable ({self.HINT})")
        self.assertEqual(reason, self.HINT)

    def test_direct_backend_reason_and_hello(self):
        backend = _tpm_keyslot_mod.DirectBackend()
        hello = backend.hello()
        self.assertEqual(hello["detail"], self.HINT)
        self.assertTrue(hello["tools_missing"])

    def test_status_report_says_why_the_version_is_unknown(self):
        from cryptoluggage.__main__ import _tpm_status_report
        backend = _tpm_keyslot_mod.DirectBackend()
        with unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend", return_value=backend):
            report = _tpm_status_report()
        self.assertIn("TPM reachable: False", report)
        self.assertIn(self.HINT, report)
        self.assertIn("tpm2-tools version: not installed (sudo apt install tpm2-tools)", report)

    def test_status_report_from_a_daemon_with_unknown_version(self):
        from cryptoluggage.__main__ import _tpm_status_report

        class _B(_tpm_keyslot_mod.DaemonBackend):
            def __init__(self):
                pass

            def hello(self):
                return {"ok": True, "tpm_reachable": False, "param_encryption": False,
                        "tpm2_tools_version": "unknown", "detail": "boom"}
        with unittest.mock.patch("cryptoluggage.tpm_keyslot.select_backend", return_value=_B()):
            report = _tpm_status_report()
        self.assertIn("Why not: boom", report)
        self.assertIn("tpm2-tools version: unknown (the daemon could not run them)", report)


class TestToolsInstallStep(unittest.TestCase):
    """The distro -> tpm2-tools install command mapping and the script step (nothing runs)."""

    @staticmethod
    def _which(*present):
        return lambda name: f"/usr/bin/{name}" if name in present else None

    def test_mapping(self):
        cases = [
            ({"ID": "ubuntu", "ID_LIKE": "debian"}, ("apt-get",), ["apt-get", "install", "-y", "tpm2-tools"]),
            ({"ID": "raspbian"}, ("apt-get",), ["apt-get", "install", "-y", "tpm2-tools"]),
            ({"ID": "linuxmint", "ID_LIKE": "ubuntu debian"}, ("apt-get",), ["apt-get", "install", "-y", "tpm2-tools"]),
            ({"ID": "fedora"}, ("dnf",), ["dnf", "install", "-y", "tpm2-tools"]),
            ({"ID": "centos", "ID_LIKE": "rhel fedora"}, ("yum",), ["yum", "install", "-y", "tpm2-tools"]),
            ({"ID": "opensuse-leap", "ID_LIKE": "suse opensuse"}, ("zypper",),
             ["zypper", "--non-interactive", "install", "tpm2-tools"]),
            ({"ID": "manjaro", "ID_LIKE": "arch"}, ("pacman",), ["pacman", "-S", "--noconfirm", "tpm2-tools"]),
            ({"ID": "alpine"}, ("apk",), ["apk", "add", "tpm2-tools"]),
        ]
        for release, present, expected in cases:
            self.assertEqual(units.tools_install_command(release, self._which(*present)), expected, release)

    def test_unknown_distro_or_missing_manager_is_none(self):
        self.assertIsNone(units.tools_install_command({"ID": "plan9"}, self._which("apt-get")))
        self.assertIsNone(units.tools_install_command({"ID": "debian"}, self._which()))
        self.assertIsNone(units.tools_install_command({"ID": "debian"}, lambda n: None))

    def test_etc_issue_fallback(self):
        with unittest.mock.patch("platform.freedesktop_os_release", side_effect=OSError), \
                unittest.mock.patch("builtins.open", unittest.mock.mock_open(read_data="Ubuntu 24.04 LTS \\n \\l")):
            self.assertEqual(units.tools_install_command(None, self._which("apt-get")),
                             ["apt-get", "install", "-y", "tpm2-tools"])

    def test_missing_tools_detection_uses_the_allow_list(self):
        empty = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, empty, True)
        self.assertEqual(units.tpm_tools_missing(empty), sorted(tpm_ops._TOOLS))
        for tool in tpm_ops._TOOLS:
            open(os.path.join(empty, tool), "w").close()
        self.assertEqual(units.tpm_tools_missing(empty), [])

    def test_script_has_the_step_only_when_asked(self):
        plain = units.build_install_script("testuser", "tss")
        self.assertNotIn("apt-get", plain)
        with_step = units.build_install_script("testuser", "tss",
                                               ["apt-get", "install", "-y", "tpm2-tools"])
        self.assertIn("\napt-get install -y tpm2-tools\n", with_step)
        self.assertLess(with_step.index("apt-get install"), with_step.index("systemctl daemon-reload"))
        self.assertEqual(units.build_install_script("testuser", "tss"), plain)  # reproducible

    def _install(self, missing, argv, print_only=False):
        from cryptoluggage.__main__ import _cli_tpm_install
        buf = io.StringIO()
        with unittest.mock.patch("subprocess.run") as mock_run, \
                unittest.mock.patch("cryptoluggage.tpmd.units.invoking_username", return_value="testuser"), \
                unittest.mock.patch("cryptoluggage.tpmd.units.device_group_name", return_value="tss"), \
                unittest.mock.patch("cryptoluggage.tpmd.units.tpm_tools_missing", return_value=missing), \
                unittest.mock.patch("cryptoluggage.tpmd.units.tools_install_command", return_value=argv), \
                unittest.mock.patch("cryptoluggage.__main__.shutil.which", return_value="/usr/bin/x"), \
                unittest.mock.patch("os.path.isdir", return_value=True), \
                unittest.mock.patch("prompt_toolkit.prompt", return_value="nope"):
            with contextlib.redirect_stdout(buf):
                try:
                    _cli_tpm_install(print_only=print_only, uninstall=False)
                except SystemExit:
                    pass
            mock_run.assert_not_called()
        return buf.getvalue()

    def test_install_flow_announces_the_step_without_printing_the_script(self):
        out = self._install(["tpm2_unseal"], ["apt-get", "install", "-y", "tpm2-tools"])
        self.assertIn("first runs: apt-get install -y tpm2-tools", out)
        self.assertNotIn("#!/bin/sh", out)

    def test_print_only_contains_the_step(self):
        out = self._install(["tpm2_unseal"], ["apt-get", "install", "-y", "tpm2-tools"], print_only=True)
        self.assertIn("apt-get install -y tpm2-tools", out)

    def test_unknown_distro_aborts_cleanly_with_manual_instruction(self):
        out = self._install(["tpm2_unseal"], None)
        self.assertIn("install the tpm2-tools package for your distribution", out)

    def test_no_step_when_nothing_is_missing(self):
        out = self._install([], None)
        self.assertNotIn("first runs", out)
