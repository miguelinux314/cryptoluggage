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
import contextlib
import os
import signal
import subprocess
import sys
import tempfile
import time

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

# Per-REQUEST deadlines (Workstream D's numbers): the whole seal/unseal chain - every tool in
# it, sequentially - must finish within this budget, not each tool individually (an earlier
# version gave each of the up-to-seven subprocesses its own full deadline, so a merely slow
# chain could legitimately run for minutes while the daemon's stuck guard, which assumes
# "per-request deadline + margin", killed the whole daemon at 60s - found in review).
SEAL_DEADLINE_S = 30.0
UNSEAL_DEADLINE_S = 20.0
PROBE_DEADLINE_S = 5.0
_MIN_STEP_TIMEOUT_S = 0.05

# TPM2 objects with a sha256 nameAlg accept an authValue of at most 32 bytes (the digest size
# - TPM2_Create returns TPM_RC_SIZE for a larger one). The wire/local-state form of the auth
# secret is 64 hex characters; what is written to the auth file for tpm2-tools' `file:` loader
# is the 32 RAW bytes they encode - never the 64-character ASCII string itself, which is twice
# the limit and would be refused by every real chip (found in review; the fake TPM models the
# same cap so a regression here fails the no-hardware suite too).
AUTH_VALUE_BYTES = 32


class TpmOpsError(Exception):
    """A tpm2-tools chain failed (device absent, tool missing, refused, timed out). Never
    carries raw subprocess stderr in a form the daemon would echo back to a client verbatim -
    callers are responsible for turning this into one of the closed wire error codes."""


TOOLS_MISSING_DETAIL = "tpm2-tools not installed: sudo apt install tpm2-tools"


class TpmToolsMissing(TpmOpsError):
    """A tpm2-tools binary is not on disk (the package is not installed). Its own class so the
    daemon can report the actionable reason (TOOLS_MISSING_DETAIL) instead of a generic refusal."""


class TpmOpsTimeout(TpmOpsError):
    """The chain's per-request deadline expired (a distinct wire error code: 'timeout' means
    the chip did real work, and the client must never retry it immediately)."""


class _Deadline:
    """One per-request budget shared by every tool invocation in a chain."""
    __slots__ = ("at",)

    def __init__(self, budget_s: float):
        self.at = time.monotonic() + budget_s

    def remaining(self) -> float:
        return self.at - time.monotonic()


def _tool_dir() -> str:
    return os.environ.get("CRYPTOLUGGAGE_TPMD_TOOLDIR") or _DEFAULT_TOOL_DIR


def _tool_path(name: str) -> str:
    # name must always be one of the literal strings below - see the module docstring's
    # structural-safety point (1). This function does not itself enforce that; the AST-level
    # test does, by construction (every _run() call site is grepped for a literal argument).
    if name not in _TOOLS:
        raise TpmOpsError(f"{name!r} is not an allow-listed tpm2-tools binary.")
    return os.path.join(_tool_dir(), name)


def _run(tool_name: str, args: list, deadline: _Deadline, input_bytes: bytes = None) -> bytes:
    """Run one allow-listed tool with a scrubbed environment and an absolute path, within
    whatever is left of the chain's per-request deadline.
    :return: captured stdout bytes.
    :raises TpmOpsError: on a non-zero exit or missing binary; TpmOpsTimeout on deadline.
    """
    path = _tool_path(tool_name)
    remaining = deadline.remaining()
    if remaining <= 0:
        raise TpmOpsTimeout(f"{tool_name}: per-request deadline already expired.")
    env = {
        "TPM2TOOLS_TCTI": os.environ.get("CRYPTOLUGGAGE_TPMD_TCTI", "device:/dev/tpmrm0"),
        # LANG/LC_ALL pinned so tool output parsing (none of it here is locale-sensitive, but
        # kept minimal and explicit) never depends on the daemon's ambient environment.
        "LANG": "C", "LC_ALL": "C",
    }
    try:
        proc = subprocess.Popen(
            [path] + args, env=env,
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            # close_fds=True (the default, but made explicit and load-bearing here): the
            # listening socket fd and any accepted connection must never leak into a tpm2_*
            # child. start_new_session=True: puts the child in its own process group, so the
            # deadline below can kill the whole group (os.killpg), not just the directly-spawned
            # process, if a tool ever forks internally - subprocess.run()'s own timeout only
            # ever kills the direct child.
            close_fds=True, start_new_session=True)
    except FileNotFoundError as ex:
        raise TpmToolsMissing(f"{tool_name} is not installed.") from ex
    try:
        stdout, stderr = proc.communicate(input=input_bytes,
                                          timeout=max(_MIN_STEP_TIMEOUT_S, remaining))
    except subprocess.TimeoutExpired as ex:
        _kill_group(proc)
        raise TpmOpsTimeout(f"{tool_name} timed out.") from ex
    if proc.returncode != 0:
        # stderr is deliberately not included verbatim in the exception message that reaches a
        # client - see server.py, which maps this to "tpm_refused"/"internal" with a short,
        # fixed detail string instead of relaying raw tool output.
        raise TpmOpsError(
            f"{tool_name} exited {proc.returncode}: "
            f"{stderr.decode('utf-8', 'replace').strip()[:200]}")
    return stdout


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.communicate(timeout=2)
    except (subprocess.TimeoutExpired, OSError, ValueError):
        pass


def _auth_value_bytes(auth_secret_hex: str) -> bytes:
    try:
        raw = bytes.fromhex(auth_secret_hex)
    except (TypeError, ValueError) as ex:
        raise TpmOpsError("auth secret is not hex.") from ex
    if len(raw) != AUTH_VALUE_BYTES:
        raise TpmOpsError("auth secret has the wrong length.")
    return raw


def _write_auth_file(dir_path: str, auth_secret_hex: str) -> str:
    auth_path = os.path.join(dir_path, "auth")
    raw = _auth_value_bytes(auth_secret_hex)
    fd = os.open(auth_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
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


@contextlib.contextmanager
def _runtime_tmp_dir(prefix: str):
    """A fresh 0700 scratch dir under _runtime_tmp_base(), for exactly the lifetime of one
    seal/unseal/probe chain. Wraps a bare OSError (the base dir is missing, or - in a sandboxed
    daemon with no RuntimeDirectory= and a read-only fallback /tmp - not writable) into a
    TpmOpsError, so a filesystem/sandbox problem is reported the same fail-closed way as a chip
    refusal instead of escaping as an unhandled exception (found in review: it used to reach the
    server's generic 'internal' catch-all with no useful detail)."""
    try:
        with tempfile.TemporaryDirectory(dir=_runtime_tmp_base(), prefix=prefix) as tmp_dir:
            os.chmod(tmp_dir, 0o700)
            yield tmp_dir
    except OSError as ex:
        raise TpmOpsError(f"could not use a local scratch directory: {ex}") from ex


def _createprimary(tmp_dir: str, deadline: _Deadline) -> str:
    primary_ctx = os.path.join(tmp_dir, "primary.ctx")
    _run("tpm2_createprimary", [
        "-C", protocol.PRIMARY_HIERARCHY,
        "-G", protocol.PRIMARY_TEMPLATE,
        "-g", protocol.PRIMARY_NAME_ALG,
        "-a", protocol.PRIMARY_ATTRIBUTES,
        "-c", primary_ctx,
    ], deadline)
    return primary_ctx


def seal_unbound(auth_secret_hex: str, plaintext: bytes) -> dict:
    """Workstream D's unbound seal chain. :return: the wrapped_key container dict (not yet
    base64/JSON-encoded for storage - the caller does that)."""
    deadline = _Deadline(SEAL_DEADLINE_S)
    with _runtime_tmp_dir("cl-tpm-") as tmp_dir:
        primary_ctx = _createprimary(tmp_dir, deadline)
        auth_path = _write_auth_file(tmp_dir, auth_secret_hex)
        pub_path = os.path.join(tmp_dir, "sealed.pub")
        priv_path = os.path.join(tmp_dir, "sealed.priv")
        try:
            _run("tpm2_create", [
                "-C", primary_ctx, "-g", protocol.OBJECT_NAME_ALG,
                "-u", pub_path, "-r", priv_path,
                "-i", "-", "-p", f"file:{auth_path}",
                "-a", protocol.OBJECT_ATTRIBUTES_UNBOUND,
            ], deadline, input_bytes=plaintext)
        finally:
            _shred(auth_path)
        return _build_container(pub_path, priv_path, pcr_bound=False, pcrs=None)


def seal_pcr(pcrs: str, auth_secret_hex, plaintext: bytes) -> dict:
    """Workstream D's PCR-bound seal chain.

    :param auth_secret_hex: the usual case - PolicyPCR THEN PolicyAuthValue, in that exact
      order (the order is baked into the resulting policy digest, and must be replayed
      identically at unseal time), producing a POLICY_PCR container.
      **None** (2026-10-13, owner's explicit "no extra key" opt-in - see protocol.py's
      POLICY_PCR_ONLY) - PolicyPCR alone, no PolicyAuthValue step at all, and the sealed
      object gets no auth value whatsoever (tpm2_create's -p omitted entirely): satisfying
      the PCR policy is the only gate, producing a POLICY_PCR_ONLY container. The caller
      (server.py) is responsible for only taking this path when the request explicitly asked
      for require_auth=False - this function itself does not re-check that policy choice.
    """
    if pcrs not in protocol.ALLOWED_PCRS:
        raise TpmOpsError("pcrs is not one of the two allowed selections.")
    deadline = _Deadline(SEAL_DEADLINE_S)
    with _runtime_tmp_dir("cl-tpm-") as tmp_dir:
        primary_ctx = _createprimary(tmp_dir, deadline)
        auth_path = _write_auth_file(tmp_dir, auth_secret_hex) if auth_secret_hex else None
        session_ctx = os.path.join(tmp_dir, "session.ctx")
        policy_digest = os.path.join(tmp_dir, "policy.digest")
        pub_path = os.path.join(tmp_dir, "sealed.pub")
        priv_path = os.path.join(tmp_dir, "sealed.priv")
        try:
            _run("tpm2_startauthsession", ["-S", session_ctx], deadline)
            try:
                if auth_secret_hex:
                    _run("tpm2_policypcr", ["-S", session_ctx, "-l", pcrs], deadline)
                    _run("tpm2_policyauthvalue",
                         ["-S", session_ctx, "-L", policy_digest], deadline)
                else:
                    # PolicyPCR is the only (and therefore last) step - the digest is written
                    # out here instead.
                    _run("tpm2_policypcr",
                         ["-S", session_ctx, "-l", pcrs, "-L", policy_digest], deadline)
            finally:
                _run("tpm2_flushcontext", [session_ctx], deadline)
            create_args = [
                "-C", primary_ctx, "-g", protocol.OBJECT_NAME_ALG,
                "-u", pub_path, "-r", priv_path, "-i", "-",
            ]
            if auth_path is not None:
                create_args += ["-p", f"file:{auth_path}"]
            create_args += ["-L", policy_digest, "-a", protocol.OBJECT_ATTRIBUTES_PCR]
            _run("tpm2_create", create_args, deadline, input_bytes=plaintext)
        finally:
            if auth_path is not None:
                _shred(auth_path)
        return _build_container(pub_path, priv_path, pcr_bound=True, pcrs=pcrs,
                                require_auth=auth_secret_hex is not None)


def _build_container(pub_path: str, priv_path: str, pcr_bound: bool, pcrs,
                     require_auth: bool = True) -> dict:
    with open(pub_path, "rb") as f:
        pub = base64.b64encode(f.read()).decode("ascii")
    with open(priv_path, "rb") as f:
        priv = base64.b64encode(f.read()).decode("ascii")
    if pcr_bound:
        policy = protocol.POLICY_PCR if require_auth else protocol.POLICY_PCR_ONLY
    else:
        policy = protocol.POLICY_UNBOUND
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
        "policy": list(policy),
        "pub": pub, "priv": priv,
    }
    if pcr_bound:
        container["pcrs"] = pcrs
    return container


def unseal(container: dict, auth_secret_hex=None) -> bytes:
    """Workstream D's unseal chains (unbound / PCR-bound, with or without an auth value - see
    protocol.container_requires_auth). :param auth_secret_hex: required unless the container
    is a POLICY_PCR_ONLY one (the "no extra key" opt-in - see protocol.py), in which case it
    must be None; the caller (server.py) enforces this via validate_request before this is
    ever reached, but this function also refuses to proceed on a mismatch rather than
    silently ignoring an unexpected auth_secret or treating a missing required one as
    "unbound". :raises TpmOpsError: on any failure (wrong auth, PCR drift, device absent,
    malformed container) - a plain fail-closed None from the daemon/backend's point of view.
    """
    protocol.validate_container(container)
    pcr_bound = protocol.is_pcr_bound(container)
    requires_auth = protocol.container_requires_auth(container)
    if requires_auth and not auth_secret_hex:
        raise TpmOpsError("This container requires an auth secret, but none was given.")
    if not requires_auth and auth_secret_hex:
        raise TpmOpsError("This container (POLICY_PCR_ONLY) takes no auth secret.")
    deadline = _Deadline(UNSEAL_DEADLINE_S)
    with _runtime_tmp_dir("cl-tpm-") as tmp_dir:
        primary_ctx = _createprimary(tmp_dir, deadline)
        pub_path = os.path.join(tmp_dir, "sealed.pub")
        priv_path = os.path.join(tmp_dir, "sealed.priv")
        with open(pub_path, "wb") as f:
            f.write(base64.b64decode(container["pub"], validate=True))
        with open(priv_path, "wb") as f:
            f.write(base64.b64decode(container["priv"], validate=True))
        obj_ctx = os.path.join(tmp_dir, "obj.ctx")
        _run("tpm2_load", [
            "-C", primary_ctx, "-u", pub_path, "-r", priv_path, "-c", obj_ctx,
        ], deadline)

        auth_path = _write_auth_file(tmp_dir, auth_secret_hex) if requires_auth else None
        try:
            if pcr_bound:
                session_ctx = os.path.join(tmp_dir, "session.ctx")
                _run("tpm2_startauthsession", ["--policy-session", "-S", session_ctx], deadline)
                try:
                    _run("tpm2_policypcr", ["-S", session_ctx, "-l", container["pcrs"]],
                         deadline)
                    if requires_auth:
                        _run("tpm2_policyauthvalue", ["-S", session_ctx], deadline)
                        unseal_auth = f"session:{session_ctx}+file:{auth_path}"
                    else:
                        unseal_auth = f"session:{session_ctx}"
                    out = _run("tpm2_unseal", ["-c", obj_ctx, "-p", unseal_auth], deadline)
                finally:
                    _run("tpm2_flushcontext", [session_ctx], deadline)
            else:
                out = _run("tpm2_unseal", ["-c", obj_ctx, "-p", f"file:{auth_path}"], deadline)
        finally:
            if auth_path is not None:
                _shred(auth_path)
        return out


def probe() -> dict:
    """A cheap, read-only-ish reachability probe: attempt tpm2_createprimary + flush in a throw-
    away tempdir. Used for hello()'s tpm_reachable field. Never leaves anything behind (a fresh
    primary is transient - nothing is persisted, per Workstream E's "nothing persists on the
    chip, ever")."""
    try:
        with _runtime_tmp_dir("cl-tpm-probe-") as td:
            _createprimary(td, _Deadline(PROBE_DEADLINE_S))
        return {"tpm_reachable": True}
    except TpmToolsMissing:
        return {"tpm_reachable": False, "tools_missing": True, "detail": TOOLS_MISSING_DETAIL}
    except TpmOpsError as ex:
        return {"tpm_reachable": False, "detail": str(ex)[:200]}
