#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Regression tests for the TPM keyslot (ROADMAP.md Workstream D) and its access-broker
daemon, cryptoluggage-tpmd (Workstream E).

No real hardware, no real systemd, no real privilege escalation anywhere in this file - see
test/fake_tpm2/ (a fake tpm2-tools implementing real HMAC/policy-digest authorization
semantics) and the CRYPTOLUGGAGE_TPM_BACKEND=direct / CRYPTOLUGGAGE_TPMD_TOOLDIR overrides that
point tpm_ops.py at it instead of /usr/bin. Every tpm-install/tpm-uninstall test mocks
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

_MODULE_ANCHOR_DIR = tempfile.mkdtemp(prefix="cryptoluggage-tpmd-test-anchors-")
os.environ["CRYPTOLUGGAGE_ANCHOR_DIR"] = _MODULE_ANCHOR_DIR
atexit.register(shutil.rmtree, _MODULE_ANCHOR_DIR, True)

_FAKE_TPM2_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_tpm2")
_FAKE_PCR_STATE_PATH = os.path.join(_FAKE_TPM2_DIR, "_fake_tpm_pcr_state.json")

import cryptoluggage
from cryptoluggage import Luggage, PassphraseFactor
from cryptoluggage.luggage import KeyslotError, BadPasswordOrCorruptedException, LuggageAEAD
from cryptoluggage.tpmd import protocol, tpm_ops, server, units
from cryptoluggage.tpm_keyslot import (
    Tpm2Factor, DirectBackend, DaemonBackend, select_backend, BIND_LEVELS,
    write_local_auth_secret, read_local_auth_secret, forget_local_auth_secret,
)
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


# --- Base class: points tpm_ops.py at test/fake_tpm2/ instead of /usr/bin ---------------------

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

    def test_validate_container_rejects_pcr_bound_without_authvalue(self):
        """The single most important regression test in this file (ROADMAP.md): a PCR-bound
        object (userwithauth cleared) whose declared policy omits "authvalue" would, on a real
        TPM, let anyone who merely satisfies the PCR policy unseal it - no auth secret gate at
        all. This must be rejected structurally, before any subprocess is ever spawned."""
        container = self._valid_unbound_container()
        container["object"]["attributes"] = protocol.OBJECT_ATTRIBUTES_PCR
        container["policy"] = ["pcr"]  # authvalue OMITTED - the exact bug being guarded against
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
        real_run = subprocess.run

        def spying_run(argv, *a, **kw):
            seen_argvs.append(list(argv))
            return real_run(argv, *a, **kw)

        with unittest.mock.patch("subprocess.run", side_effect=spying_run):
            container = tpm_ops.seal_unbound(auth_secret, pt)
            tpm_ops.unseal(container, auth_secret)
        flat = " ".join(a for argv in seen_argvs for a in argv)
        self.assertNotIn(auth_secret, flat)
        self.assertNotIn(pt.hex(), flat)
        self.assertNotIn(base64.b64encode(pt).decode(), flat)

    def test_run_only_accepts_allow_listed_tool_names(self):
        with self.assertRaises(tpm_ops.TpmOpsError):
            tpm_ops._run("tpm2_clear", [])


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
    """ROADMAP.md hard safety rule: tpm-install/tpm-uninstall tests must mock subprocess.run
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

    def test_uninstall_print_only_never_calls_subprocess(self):
        from cryptoluggage.__main__ import _cli_tpm_uninstall
        with unittest.mock.patch("subprocess.run") as mock_run:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _cli_tpm_uninstall(print_only=True)
            mock_run.assert_not_called()
        self.assertIn("#!/bin/sh", buf.getvalue())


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
        consuming one of this uid's IN_FLIGHT_CAP_PER_UID=2 slots per malformed request - a
        self-inflicted lockout after just two bad frames, all from the same test-process uid."""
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
            lug = Luggage.create_new(path=path, passphrase=bytearray(password.encode()),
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
            with Luggage.create_new(path=path, passphrase=bytearray(b"x" * 10),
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
            lug = Luggage.create_new(path=path, passphrase=bytearray(password.encode()),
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

    def test_change_password_requires_current_passphrase(self):
        with self._v2_lug_with_tpm() as (password, path, lug):
            main = Main(luggage=lug)
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                     return_value=bytearray(b"totally wrong")):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    result = main.change_password()
                self.assertFalse(result)
                self.assertIn("not this Luggage's current passphrase", buf.getvalue())

    def test_change_password_succeeds_with_correct_current_passphrase(self):
        with self._v2_lug_with_tpm() as (password, path, lug):
            main = Main(luggage=lug)
            calls = [bytearray(password.encode()), bytearray(b"newpass123456"),
                    bytearray(b"newpass123456")]
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                     side_effect=calls):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    result = main.change_password()
                self.assertTrue(result)

    def test_revoke_passphrase_slot_requires_current_passphrase(self):
        with self._v2_lug_with_tpm() as (password, path, lug):
            main = Main(luggage=lug)
            passphrase_slot = next(
                s["slot_id"] for s in lug.list_keyslots() if s["type"] == "passphrase")
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes",
                                     return_value=bytearray(b"totally wrong")):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    result = main.revoke_keyslot(passphrase_slot)
                self.assertFalse(result)
            self.assertEqual(
                len([s for s in lug.list_keyslots() if s["type"] == "passphrase"]), 1)

    def test_revoke_tpm_slot_does_not_require_passphrase(self):
        with self._v2_lug_with_tpm() as (password, path, lug):
            main = Main(luggage=lug)
            # Enroll a second TPM slot at a different level so revoking one doesn't hit the
            # "last remaining keyslot" refusal.
            lug.enroll_keyslot(Tpm2Factor(bind="machine"))
            tpm_slot = next(
                s["slot_id"] for s in lug.list_keyslots()
                if s["type"] == "tpm2" and s["pcr_binding"] == "machine")
            with unittest.mock.patch("cryptoluggage.__main__.getpass_bytes") as mock_getpass:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    result = main.revoke_keyslot(tpm_slot)
                self.assertTrue(result)
                mock_getpass.assert_not_called()


if __name__ == "__main__":
    unittest.main()
