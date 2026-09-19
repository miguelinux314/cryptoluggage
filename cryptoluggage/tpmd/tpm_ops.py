"""The single home of every tpm2-tools invocation in cryptoluggage (ROADMAP.md Workstream E).

Both DaemonBackend's server (server.py, running with tss access) and a caller-level
DirectBackend (cryptoluggage.tpm_keyslot, for a caller who already has /dev/tpmrm0 access for
some other reason) call the functions in this module - never a second, potentially-drifting
copy of Workstream D's corrected policy command chains.

Structural safety (ROADMAP.md's "enforced four ways, not by policy alone"):
  (1) _TOOLS is a frozen allow-list of tool binary names; every _run() call site passes a
      string LITERAL, never a variable, checked by an AST-parsing test (test/test_tpmd.py).
  (2) A CI test greps the entire installed payload (comments/docstrings included) for every
      forbidden tpm2-tools command name.
  (3) Tools are invoked by absolute path, with a scrubbed environment
      (TPM2TOOLS_TCTI=device:/dev/tpmrm0 pinned, no PATH search).
  (4) Sensitive bytes (the master key, the auth secret) reach the TPM via files/stdin, never
      argv; the one field that does reach argv (pcrs) is a closed two-value enum.
"""

import base64
import os
import subprocess
import sys
import tempfile

# This module is installed BOTH as part of the cryptoluggage package (DirectBackend, imported
# as cryptoluggage.tpmd.tpm_ops) AND, verbatim, as one of the daemon's standalone flat-layout
# payload files (see units.py) where it sits beside a sibling protocol.py with no cryptoluggage
# package present at all. The sys.path.insert must run before the import attempt below - see
# server.py's module docstring for the full "python3 -I" story this mirrors.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from cryptoluggage.tpmd import protocol
except ImportError:
    import protocol

# Frozen allow-list: tool name -> absolute path template. CRYPTOLUGGAGE_TPMD_TOOLDIR (honoured
# UNCONDITIONALLY - see ROADMAP.md, not gated on "does this process hold tss") overrides the
# directory prefix, for tests pointing at test/fake_tpm2 instead of the real /usr/bin. What is
# actually enforced by test is that the GENERATED systemd unit never sets that variable.
_DEFAULT_TOOL_DIR = "/usr/bin"
_TOOLS = frozenset({
    "tpm2_createprimary", "tpm2_create", "tpm2_load", "tpm2_unseal",
    "tpm2_startauthsession", "tpm2_policypcr", "tpm2_policyauthvalue", "tpm2_flushcontext",
})

_SEAL_DEADLINE_S = 30
_UNSEAL_DEADLINE_S = 20
_PROBE_DEADLINE_S = 5


class TpmOpsError(Exception):
    """A tpm2-tools chain failed (device absent, tool missing, refused, timed out). Never
    carries raw subprocess stderr in a form the daemon would echo back to a client verbatim -
    callers are responsible for turning this into one of the closed wire error codes."""


def _tool_dir() -> str:
    return os.environ.get("CRYPTOLUGGAGE_TPMD_TOOLDIR") or _DEFAULT_TOOL_DIR


def _tool_path(name: str) -> str:
    # name must always be one of the literal strings below - see the module docstring's
    # structural-safety point (1). This function does not itself enforce that; the AST-level
    # test does, by construction (every _run() call site is grepped for a literal argument).
    if name not in _TOOLS:
        raise TpmOpsError(f"{name!r} is not an allow-listed tpm2-tools binary.")
    return os.path.join(_tool_dir(), name)


def _run(tool_name: str, args: list, input_bytes: bytes = None, timeout: float = 20.0) -> bytes:
    """Run one allow-listed tool with a scrubbed environment and an absolute path.
    :return: captured stdout bytes.
    :raises TpmOpsError: on a non-zero exit, timeout, or missing binary.
    """
    path = _tool_path(tool_name)
    env = {
        "TPM2TOOLS_TCTI": os.environ.get("CRYPTOLUGGAGE_TPMD_TCTI", "device:/dev/tpmrm0"),
        # LANG/LC_ALL pinned so tool output parsing (none of it here is locale-sensitive, but
        # kept minimal and explicit) never depends on the daemon's ambient environment.
        "LANG": "C", "LC_ALL": "C",
    }
    try:
        result = subprocess.run(
            [path] + args, input=input_bytes, env=env, timeout=timeout,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            # close_fds=True (the default, but made explicit and load-bearing here): the
            # listening socket fd and any accepted connection must never leak into a tpm2_*
            # child. start_new_session=True: puts the child in its own process group, so a
            # deadline can kill the whole group, not just the directly-spawned process, if a
            # tool ever forks internally.
            close_fds=True, start_new_session=True)
    except FileNotFoundError as ex:
        raise TpmOpsError(f"{tool_name} is not installed.") from ex
    except subprocess.TimeoutExpired as ex:
        raise TpmOpsError(f"{tool_name} timed out.") from ex
    if result.returncode != 0:
        # stderr is deliberately not included verbatim in the exception message that reaches a
        # client - see server.py, which maps this to "tpm_refused"/"internal" with a short,
        # fixed detail string instead of relaying raw tool output.
        raise TpmOpsError(
            f"{tool_name} exited {result.returncode}: "
            f"{result.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return result.stdout


def _write_auth_file(dir_path: str, auth_secret_hex: bytes) -> str:
    auth_path = os.path.join(dir_path, "auth")
    fd = os.open(auth_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(auth_secret_hex)
    except Exception:
        _shred(auth_path)
        raise
    return auth_path


def _shred(path: str) -> None:
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            f.write(b"\x00" * size)
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError:
        pass


def _runtime_tmp_base() -> str:
    return (os.environ.get("CRYPTOLUGGAGE_RUNTIME_DIR") or os.environ.get("XDG_RUNTIME_DIR")
            or tempfile.gettempdir())


def _createprimary(tmp_dir: str) -> str:
    primary_ctx = os.path.join(tmp_dir, "primary.ctx")
    _run("tpm2_createprimary", [
        "-C", protocol.PRIMARY_HIERARCHY,
        "-G", protocol.PRIMARY_TEMPLATE,
        "-g", protocol.PRIMARY_NAME_ALG,
        "-a", protocol.PRIMARY_ATTRIBUTES,
        "-c", primary_ctx,
    ], timeout=_SEAL_DEADLINE_S)
    return primary_ctx


def seal_unbound(auth_secret_hex: str, plaintext: bytes) -> dict:
    """Workstream D's unbound seal chain. :return: the wrapped_key container dict (not yet
    base64/JSON-encoded for storage - the caller does that)."""
    with tempfile.TemporaryDirectory(dir=_runtime_tmp_base(), prefix="cl-tpm-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        primary_ctx = _createprimary(tmp_dir)
        auth_path = _write_auth_file(tmp_dir, auth_secret_hex.encode("ascii"))
        pub_path = os.path.join(tmp_dir, "sealed.pub")
        priv_path = os.path.join(tmp_dir, "sealed.priv")
        try:
            _run("tpm2_create", [
                "-C", primary_ctx, "-g", protocol.OBJECT_NAME_ALG,
                "-u", pub_path, "-r", priv_path,
                "-i", "-", "-p", f"file:{auth_path}",
                "-a", protocol.OBJECT_ATTRIBUTES_UNBOUND,
            ], input_bytes=plaintext, timeout=_SEAL_DEADLINE_S)
        finally:
            _shred(auth_path)
        return _build_container(pub_path, priv_path, pcr_bound=False, pcrs=None)


def seal_pcr(pcrs: str, auth_secret_hex: str, plaintext: bytes) -> dict:
    """Workstream D's PCR-bound seal chain - PolicyPCR THEN PolicyAuthValue, in that exact
    order (the order is baked into the resulting policy digest, and must be replayed
    identically at unseal time)."""
    if pcrs not in protocol.ALLOWED_PCRS:
        raise TpmOpsError("pcrs is not one of the two allowed selections.")
    with tempfile.TemporaryDirectory(dir=_runtime_tmp_base(), prefix="cl-tpm-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        primary_ctx = _createprimary(tmp_dir)
        auth_path = _write_auth_file(tmp_dir, auth_secret_hex.encode("ascii"))
        session_ctx = os.path.join(tmp_dir, "session.ctx")
        policy_digest = os.path.join(tmp_dir, "policy.digest")
        pub_path = os.path.join(tmp_dir, "sealed.pub")
        priv_path = os.path.join(tmp_dir, "sealed.priv")
        try:
            _run("tpm2_startauthsession", ["-S", session_ctx], timeout=_SEAL_DEADLINE_S)
            try:
                _run("tpm2_policypcr", ["-S", session_ctx, "-l", pcrs], timeout=_SEAL_DEADLINE_S)
                _run("tpm2_policyauthvalue", ["-S", session_ctx, "-L", policy_digest],
                     timeout=_SEAL_DEADLINE_S)
            finally:
                _run("tpm2_flushcontext", [session_ctx], timeout=_SEAL_DEADLINE_S)
            _run("tpm2_create", [
                "-C", primary_ctx, "-g", protocol.OBJECT_NAME_ALG,
                "-u", pub_path, "-r", priv_path,
                "-i", "-", "-p", f"file:{auth_path}", "-L", policy_digest,
                "-a", protocol.OBJECT_ATTRIBUTES_PCR,
            ], input_bytes=plaintext, timeout=_SEAL_DEADLINE_S)
        finally:
            _shred(auth_path)
        return _build_container(pub_path, priv_path, pcr_bound=True, pcrs=pcrs)


def _build_container(pub_path: str, priv_path: str, pcr_bound: bool, pcrs) -> dict:
    with open(pub_path, "rb") as f:
        pub = base64.b64encode(f.read()).decode("ascii")
    with open(priv_path, "rb") as f:
        priv = base64.b64encode(f.read()).decode("ascii")
    container = {
        "v": protocol.CONTAINER_VERSION, "t": protocol.CONTAINER_TYPE,
        "primary": {
            "hierarchy": protocol.PRIMARY_HIERARCHY, "template": protocol.PRIMARY_TEMPLATE,
            "name_alg": protocol.PRIMARY_NAME_ALG, "attributes": protocol.PRIMARY_ATTRIBUTES,
        },
        "object": {
            "name_alg": protocol.OBJECT_NAME_ALG,
            "attributes": (protocol.OBJECT_ATTRIBUTES_PCR if pcr_bound
                            else protocol.OBJECT_ATTRIBUTES_UNBOUND),
        },
        "policy": protocol.POLICY_PCR if pcr_bound else list(protocol.POLICY_UNBOUND),
        "pub": pub, "priv": priv,
    }
    if pcr_bound:
        container["pcrs"] = pcrs
    return container


def unseal(container: dict, auth_secret_hex: str) -> bytes:
    """Workstream D's unseal chains (unbound / PCR-bound). :raises TpmOpsError: on any failure
    (wrong auth, PCR drift, device absent, malformed container) - a plain fail-closed None from
    the daemon/backend's point of view."""
    protocol.validate_container(container)
    pcr_bound = protocol.is_pcr_bound(container)
    with tempfile.TemporaryDirectory(dir=_runtime_tmp_base(), prefix="cl-tpm-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        primary_ctx = _createprimary(tmp_dir)
        pub_path = os.path.join(tmp_dir, "sealed.pub")
        priv_path = os.path.join(tmp_dir, "sealed.priv")
        with open(pub_path, "wb") as f:
            f.write(base64.b64decode(container["pub"], validate=True))
        with open(priv_path, "wb") as f:
            f.write(base64.b64decode(container["priv"], validate=True))
        obj_ctx = os.path.join(tmp_dir, "obj.ctx")
        _run("tpm2_load", [
            "-C", primary_ctx, "-u", pub_path, "-r", priv_path, "-c", obj_ctx,
        ], timeout=_UNSEAL_DEADLINE_S)

        auth_path = _write_auth_file(tmp_dir, auth_secret_hex.encode("ascii"))
        try:
            if pcr_bound:
                session_ctx = os.path.join(tmp_dir, "session.ctx")
                _run("tpm2_startauthsession", ["--policy-session", "-S", session_ctx],
                     timeout=_UNSEAL_DEADLINE_S)
                try:
                    _run("tpm2_policypcr", ["-S", session_ctx, "-l", container["pcrs"]],
                         timeout=_UNSEAL_DEADLINE_S)
                    _run("tpm2_policyauthvalue", ["-S", session_ctx], timeout=_UNSEAL_DEADLINE_S)
                    out = _run("tpm2_unseal", [
                        "-c", obj_ctx,
                        "-p", f"session:{session_ctx}+file:{auth_path}",
                    ], timeout=_UNSEAL_DEADLINE_S)
                finally:
                    _run("tpm2_flushcontext", [session_ctx], timeout=_UNSEAL_DEADLINE_S)
            else:
                out = _run("tpm2_unseal", ["-c", obj_ctx, "-p", f"file:{auth_path}"],
                            timeout=_UNSEAL_DEADLINE_S)
        finally:
            _shred(auth_path)
        return out


def probe() -> dict:
    """A cheap, read-only-ish reachability probe: attempt tpm2_createprimary + flush in a throw-
    away tempdir. Used for hello()'s tpm_reachable field. Never leaves anything behind (a fresh
    primary is transient - nothing is persisted, per Workstream E's "nothing persists on the
    chip, ever")."""
    try:
        with tempfile.TemporaryDirectory(dir=_runtime_tmp_base(), prefix="cl-tpm-probe-") as td:
            os.chmod(td, 0o700)
            _createprimary_probe(td)
        return {"tpm_reachable": True}
    except TpmOpsError as ex:
        return {"tpm_reachable": False, "detail": str(ex)[:200]}


def _createprimary_probe(tmp_dir: str) -> None:
    _run("tpm2_createprimary", [
        "-C", protocol.PRIMARY_HIERARCHY, "-G", protocol.PRIMARY_TEMPLATE,
        "-g", protocol.PRIMARY_NAME_ALG, "-a", protocol.PRIMARY_ATTRIBUTES,
        "-c", os.path.join(tmp_dir, "primary.ctx"),
    ], timeout=_PROBE_DEADLINE_S)
