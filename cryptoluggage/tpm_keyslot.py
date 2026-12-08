"""The TPM keyslot (ROADMAP.md Workstream D): Tpm2Factor and the backend seam it uses.

Tpm2Factor seals/unseals the Luggage's master key DIRECTLY (subclassing KeyslotFactor, not
AEADKeyslotFactor) - TPM sealing already provides AEAD-equivalent protection (confidentiality +
integrity, chip-managed), so deriving a KEK and re-wrapping with LuggageAEAD would be a
redundant second layer.

Backend seam: Tpm2Factor never calls subprocess/tpm2-tools directly. It calls a Tpm2Backend
(hello/seal/unseal) - DaemonBackend (the cryptoluggage-tpmd broker over a Unix socket) or
DirectBackend (in-process cryptoluggage.tpmd.tpm_ops, for a caller who already has direct
/dev/tpmrm0 access). Both ultimately run exactly Workstream D's command chains, via exactly one
module (cryptoluggage.tpmd.tpm_ops) - never a second, potentially-drifting copy.
"""

import base64
import datetime
import hashlib
import json
import os
import platform
import secrets
import socket
import time

import portalocker

from cryptoluggage import boot_media
from cryptoluggage import hostos
from cryptoluggage import luggage as _luggage_module
from cryptoluggage.luggage import (
    KeyslotFactor, KeyslotError, LuggageAEAD, _local_state_dir, _write_local_state_atomic,
    _luggage_id_filename_token)
from cryptoluggage.tpmd import protocol

TPM2_SLOT_TYPE = "tpm2"

# The only two PCR selections this cryptoluggage version will ever build a policy for (a closed
# enum everywhere in this codebase - see ROADMAP.md).
_PCR_FOR_BIND = {"none": None, "machine": protocol.PCR_MACHINE, "os": protocol.PCR_OS}
BIND_LEVELS = frozenset(_PCR_FOR_BIND)

_HELLO_TIMEOUT_S = 10
_SEAL_TIMEOUT_S = 45   # queue-wait + chain deadline (30s seal), per ROADMAP.md
_UNSEAL_TIMEOUT_S = 35  # queue-wait + chain deadline (20s unseal)


TPM_UNSUPPORTED_ON_WINDOWS = hostos.TPM_UNSUPPORTED_ON_WINDOWS


def unsupported_platform_reason() -> "str | None":
    """Why TPM keyslots cannot work on this operating system at all (Windows), or None where they can."""
    return TPM_UNSUPPORTED_ON_WINDOWS if hostos.is_windows() else None


class Tpm2BackendUnavailable(Exception):
    """No TPM access route exists on this machine right now (no daemon socket, no direct
    device access, or CRYPTOLUGGAGE_NO_TPM). Deliberately NOT a KeyslotError: the unlock trial
    loop treats KeyslotError as a silent miss with no last_error recorded, but "TPM support is
    unavailable" is exactly the kind of thing cl open's automatic-attempt failure line should
    be able to say - so this is left as a plain Exception, which the trial loop DOES record to
    factor.last_error."""


# --- Backend seam -----------------------------------------------------------------------------

class Tpm2Backend:
    def hello(self) -> dict:
        raise NotImplementedError

    def seal(self, profile: str, pcrs, auth_secret_hex, plaintext: bytes) -> dict:
        """auth_secret_hex is None iff profile == "pcr" and the caller explicitly opted into
        POLICY_PCR_ONLY (no auth value at all - see protocol.py). Always required for
        profile == "unbound"."""
        raise NotImplementedError

    def unseal(self, container: dict, auth_secret_hex=None) -> "bytes | None":
        """auth_secret_hex is None iff container is a POLICY_PCR_ONLY container (see
        protocol.container_requires_auth) - required for every other container shape.
        Returns None (not raises) for an ordinary refusal (wrong auth, PCR drift, device
        absent) - the same "fail closed, no exception for the routine case" contract
        Tpm2Factor.unwrap() itself follows."""
        raise NotImplementedError


class DirectBackend(Tpm2Backend):
    """A caller who already has direct /dev/tpmrm0 access for some other reason - a dev
    workstation, an appliance. Not a security boundary for anyone else (see ROADMAP.md): a user
    with direct device access already has full tpm2_clear-level capability regardless of
    whether cryptoluggage exists."""

    last_failure = None  # set by unseal(): None (an ordinary refusal), "timeout", "tool_missing", "device"

    def hello(self) -> dict:
        from cryptoluggage.tpmd import tpm_ops
        probe = tpm_ops.probe()
        response = {"ok": True, "tpm_reachable": bool(probe.get("tpm_reachable")),
                    "param_encryption": False}
        if not response["tpm_reachable"]:
            for key in ("detail", "tools_missing"):
                if probe.get(key):
                    response[key] = probe[key]
        return response

    def seal(self, profile: str, pcrs, auth_secret_hex, plaintext: bytes) -> dict:
        from cryptoluggage.tpmd import tpm_ops
        try:
            if profile == "unbound":
                return tpm_ops.seal_unbound(auth_secret_hex, plaintext)
            return tpm_ops.seal_pcr(pcrs, auth_secret_hex, plaintext)
        except tpm_ops.TpmOpsError as ex:
            raise KeyslotError(f"TPM seal failed: {ex}") from ex

    def unseal(self, container: dict, auth_secret_hex=None):
        from cryptoluggage.tpmd import tpm_ops
        self.last_failure = None
        try:
            return tpm_ops.unseal(container, auth_secret_hex)
        except tpm_ops.TpmOpsTimeout:
            self.last_failure = "timeout"
            return None
        except tpm_ops.TpmToolsMissing:
            self.last_failure = "tool_missing"
            return None
        except tpm_ops.TpmOpsError as ex:
            # Only what the message really distinguishes: a missing tool, or the device itself
            # (tpm2-tools name /dev/tpmrm0 when they cannot open it). Anything else is the
            # TPM's own refusal (policy / auth), which the chip does not tell apart further.
            text = str(ex)
            if "is not installed" in text:
                self.last_failure = "tool_missing"
            elif "tpmrm0" in text or "tcti" in text.lower():
                self.last_failure = "device"
            return None


class DaemonBackend(Tpm2Backend):
    """Talks to cryptoluggage-tpmd over its Unix socket. No exception ever escapes this class
    for a transport-level failure - see ROADMAP.md ("every transport-level failure becomes
    KeyslotError + last_error, matching the unwrap() contract exactly") - except that seal()
    (an explicit, foreground enrollment operation) raises KeyslotError loudly rather than
    failing silently, matching wrap()'s contract."""

    def __init__(self, socket_path: str = None):
        self.socket_path = socket_path or protocol.SOCKET_PATH

    def _call_once(self, request: dict, timeout: float) -> dict:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect(self.socket_path)
            sock.sendall(protocol.pack_frame(request))
            prefix = self._recv_exact(sock, 4)
            length = protocol.read_length_prefix(prefix)
            body = self._recv_exact(sock, length) if length else b""
            return protocol.unpack_frame(body)
        finally:
            sock.close()

    @staticmethod
    def _recv_exact(sock: socket.socket, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise EOFError("Connection closed before a full frame arrived.")
            data += chunk
        return data

    # "Daemon died mid-request" and nothing else: a clean EOF/short read before a complete
    # response frame, or the peer resetting the stream. NOT a socket timeout (the chip may be
    # doing real work for us right now - retrying immediately just doubles the wait, exactly
    # the case ROADMAP.md rules out for the daemon's own `timeout` error code), NOT a refused
    # connection (nothing is listening; a second connect buys nothing), NOT a malformed frame.
    _RETRY_ONCE_ON = (EOFError, ConnectionResetError, BrokenPipeError)
    _TRANSPORT_ERRORS = (EOFError, OSError, protocol.ProtocolError)

    def _call(self, request: dict, timeout: float) -> dict:
        try:
            return self._call_once(request, timeout)
        except self._RETRY_ONCE_ON as ex:
            try:
                return self._call_once(request, timeout)
            except self._TRANSPORT_ERRORS as ex2:
                raise Tpm2BackendUnavailable(
                    f"Could not reach cryptoluggage-tpmd: {ex2}") from ex2
        except self._TRANSPORT_ERRORS as ex:
            raise Tpm2BackendUnavailable(f"Could not reach cryptoluggage-tpmd: {ex}") from ex

    def hello(self) -> dict:
        return self._call({"v": protocol.CURRENT_PROTOCOL_VERSION, "op": "hello"},
                          timeout=_HELLO_TIMEOUT_S)

    def seal(self, profile: str, pcrs, auth_secret_hex, plaintext: bytes) -> dict:
        request = {"v": protocol.CURRENT_PROTOCOL_VERSION, "op": "seal", "profile": profile,
                  "plaintext": base64.b64encode(plaintext).decode("ascii")}
        if profile == "pcr":
            request["pcrs"] = pcrs
        if auth_secret_hex is None:
            # POLICY_PCR_ONLY opt-in (see protocol.py) - validate_request refuses auth_secret
            # to even be PRESENT in this case, never mind its value.
            request["require_auth"] = False
        else:
            request["auth_secret"] = auth_secret_hex
        try:
            response = self._call(request, timeout=_SEAL_TIMEOUT_S)
        except Tpm2BackendUnavailable as ex:
            raise KeyslotError(str(ex)) from ex  # wrap()'s loud-but-typed contract
        if not response.get("ok"):
            raise KeyslotError(
                f"cryptoluggage-tpmd refused to seal: {response.get('error')} "
                f"({response.get('detail', '')})")
        container = response.get("container")
        if not isinstance(container, dict):
            raise KeyslotError("cryptoluggage-tpmd returned no container.")
        return container

    def unseal(self, container: dict, auth_secret_hex=None):
        """None for the daemon's own "the TPM refused" (wrong auth secret / PCR drift - the
        ordinary miss); KeyslotError (carrying the wire error code, never any secret) for
        everything else the daemon can answer - rate_limited/busy/timeout/internal - so the
        CLI's one-line reason says "busy", not "wrong auth secret". Transport failures raise
        Tpm2BackendUnavailable, which Tpm2Factor.unwrap records the same way."""
        request = {"v": protocol.CURRENT_PROTOCOL_VERSION, "op": "unseal", "container": container}
        if auth_secret_hex is not None:
            request["auth_secret"] = auth_secret_hex
        response = self._call(request, timeout=_UNSEAL_TIMEOUT_S)
        if not response.get("ok"):
            error = response.get("error")
            if error == "tpm_refused":
                return None
            raise KeyslotError(
                f"cryptoluggage-tpmd did not unseal: {error} ({response.get('detail', '')})")
        try:
            return base64.b64decode(response.get("plaintext", ""), validate=True)
        except (TypeError, ValueError) as ex:
            raise KeyslotError("cryptoluggage-tpmd returned a malformed plaintext.") from ex


def _socket_connectable(path: str) -> bool:
    if not path or not hasattr(socket, "AF_UNIX") or not os.path.exists(path):
        return False
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(1.0)
        sock.connect(path)
        return True
    except OSError:
        return False
    finally:
        sock.close()


def select_backend(socket_path: str = None) -> "Tpm2Backend | None":
    """Backend selection order (ROADMAP.md Workstream E), exactly:
      CRYPTOLUGGAGE_NO_TPM=1 -> None;
      CRYPTOLUGGAGE_TPM_BACKEND explicit override ("none"/"daemon"/"direct");
      socket connectable -> DaemonBackend;
      else direct device access -> DirectBackend;
      else None (unavailable).
    """
    if unsupported_platform_reason() is not None:
        return None
    if os.environ.get("CRYPTOLUGGAGE_NO_TPM") == "1":
        return None
    override = os.environ.get("CRYPTOLUGGAGE_TPM_BACKEND")
    if override == "none":
        return None
    if override == "daemon":
        return DaemonBackend(socket_path)
    if override == "direct":
        return DirectBackend()
    path = socket_path or protocol.SOCKET_PATH
    if _socket_connectable(path):
        return DaemonBackend(path)
    if os.access("/dev/tpmrm0", os.R_OK | os.W_OK):
        return DirectBackend()
    return None


# --- Local per-user auth secret (ROADMAP.md: paths, shape, locking) ---------------------------

def _runtime_dir_base(create: bool):
    base = os.environ.get("CRYPTOLUGGAGE_RUNTIME_DIR") or os.environ.get("XDG_RUNTIME_DIR")
    if not base and hasattr(os, "getuid"):
        candidate = f"/run/user/{os.getuid()}"
        if os.path.isdir(candidate):
            base = candidate
    if not base:
        return None
    path = os.path.join(base, "cryptoluggage")
    if create:
        os.makedirs(path, mode=0o700, exist_ok=True)
    elif not os.path.isdir(path):
        return None
    return path


def _auth_secret_path(luggage_id: str, session: bool, create: bool):
    # luggage_id is hashed to a fixed-length token before it ever reaches a filename (see
    # _luggage_id_filename_token) - a format_version 2 luggage_id (an ML-DSA-87 public key,
    # 5184 hex chars) would otherwise overflow a filename on every common filesystem.
    if session:
        base = _runtime_dir_base(create=create)
        if base is None:
            return None
    else:
        base = _local_state_dir(luggage_id)
    return os.path.join(base, f"tpm-slot-{_luggage_id_filename_token(luggage_id)}.json")


def _load_auth_state(path) -> dict:
    if not path or not os.path.exists(path):
        return {"version": 1, "slots": {}}
    try:
        with open(path, "r") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("slots"), dict):
            return {"version": 1, "slots": {}}
        return data
    except (OSError, ValueError):
        return {"version": 1, "slots": {}}


_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"


def _current_boot_id_hash():
    """sha256 of this machine's current boot id (/proc/sys/kernel/random/boot_id - a fresh
    random UUID every boot, on every Linux kernel, systemd or not), or None if it cannot be
    read (non-Linux, a sandboxed container without /proc, ...) - the "if possible and
    available" hedge; this only ever matters on the Debian/systemd target the TPM broker
    itself supports. Hashed rather than stored raw purely for consistency with every other
    fingerprint this module stores - the boot id is not secret either way."""
    try:
        with open(_BOOT_ID_PATH, "r") as f:
            boot_id = f.read().strip()
    except OSError:
        return None
    if not boot_id:
        return None
    return hashlib.sha256(boot_id.encode("utf-8")).hexdigest()


def write_local_auth_secret(luggage_id: str, slot_id: str, auth_secret_hex: str,
                            pcr_binding: str, session: bool) -> None:
    """Persist BEFORE sealing, fsync'd (see wrap() below) - a crash then leaves only a harmless
    orphan entry, never a committed keyslot whose secret was never written.
    :raises KeyslotError: if session=True and no runtime directory is available at all - refuses
      rather than silently falling back to the persistent directory.
    """
    path = _auth_secret_path(luggage_id, session=session, create=True)
    if path is None:
        raise KeyslotError(
            "No runtime directory available ($CRYPTOLUGGAGE_RUNTIME_DIR/$XDG_RUNTIME_DIR/"
            "/run/user/<uid> all absent) for a session-scoped TPM auth secret. Refusing rather "
            "than silently falling back to persistent storage.")
    lock_path = path + ".lock"
    with portalocker.Lock(lock_path, timeout=5):
        data = _load_auth_state(path)
        data["version"] = 1
        data["luggage_id"] = luggage_id
        entry = {
            "auth_secret": auth_secret_hex,
            "pcr_binding": pcr_binding,
            "scope": "session" if session else "persistent",
            "creation_date": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        if session:
            # Only meaningful for a session-scoped secret - see prune_stale_session_secrets,
            # which is what actually enforces "session" meaning "until reboot", regardless of
            # what $XDG_RUNTIME_DIR itself does across a login-session boundary.
            boot_hash = _current_boot_id_hash()
            if boot_hash is not None:
                entry["creation_boot_hash"] = boot_hash
        data.setdefault("slots", {})[slot_id] = entry
        _write_local_state_atomic(path, data)


def prune_stale_session_secrets(luggage_id: str = None) -> None:
    """Remove every session-scoped local auth secret whose recorded creation_boot_hash does not
    match the CURRENT boot - the actual enforcement behind "session" meaning "until reboot":
    $XDG_RUNTIME_DIR is systemd's own approximation of that (tied to the login session, not
    strictly the boot), so this makes the guarantee true regardless of what the runtime
    directory happens to do across a quick logout/login. Quietly does nothing if the current
    boot id cannot be read (never guess-deletes), or if there is no session-scope runtime
    directory at all yet. Best-effort like forget_local_auth_secret - never raises.

    :param luggage_id: prune only this Luggage's session-scoped file; every such file under the
      runtime base directory when None.
    """
    current = _current_boot_id_hash()
    if current is None:
        return
    base = _runtime_dir_base(create=False)
    if base is None:
        return
    if luggage_id is not None:
        paths = [_auth_secret_path(luggage_id, session=True, create=False)]
    else:
        try:
            paths = [os.path.join(base, name) for name in os.listdir(base)
                     if name.startswith("tpm-slot-") and name.endswith(".json")]
        except OSError:
            return
    for path in paths:
        if path is None or not os.path.isfile(path):
            continue
        try:
            with portalocker.Lock(path + ".lock", timeout=5):
                data = _load_auth_state(path)
                slots = data.get("slots", {})
                stale = [slot_id for slot_id, entry in slots.items()
                        if isinstance(entry, dict)
                        and entry.get("creation_boot_hash") not in (None, current)]
                if not stale:
                    continue
                for slot_id in stale:
                    del slots[slot_id]
                if slots:
                    _write_local_state_atomic(path, data)
                else:
                    try:
                        os.remove(path)
                    except FileNotFoundError:
                        pass
        except (OSError, portalocker.exceptions.LockException):
            pass


def read_local_auth_secret(luggage_id: str, slot_id: str):
    """Read-only: never creates a runtime dir (create=False) - a missing runtime dir on the
    read side just means "no session-scoped entry", not an error. Tries persistent then
    session scope."""
    for session in (False, True):
        path = _auth_secret_path(luggage_id, session=session, create=False)
        if path is None:
            continue
        entry = _load_auth_state(path).get("slots", {}).get(slot_id)
        if isinstance(entry, dict) and isinstance(entry.get("auth_secret"), str):
            return entry["auth_secret"]
    return None


def forget_local_auth_secret(luggage_id: str, slot_id: str) -> None:
    """Best-effort removal from both scopes; deletes the file entirely once empty. Never
    raises - a leftover orphan entry is inert, never a correctness issue."""
    for session in (False, True):
        path = _auth_secret_path(luggage_id, session=session, create=False)
        if path is None:
            continue
        try:
            with portalocker.Lock(path + ".lock", timeout=5):
                data = _load_auth_state(path)
                if slot_id in data.get("slots", {}):
                    del data["slots"][slot_id]
                    if data["slots"]:
                        _write_local_state_atomic(path, data)
                    else:
                        try:
                            os.remove(path)
                        except FileNotFoundError:
                            pass
        except (OSError, portalocker.exceptions.LockException):
            pass


# --- Tpm2Factor ---------------------------------------------------------------------------

class Tpm2Factor(KeyslotFactor):
    """A TPM-sealed keyslot. Not an AEADKeyslotFactor - see this module's docstring."""

    slot_type = TPM2_SLOT_TYPE

    def __init__(self, bind: str = "none", session: bool = False, backend: Tpm2Backend = None,
                require_auth: bool = True):
        if bind not in BIND_LEVELS:
            raise ValueError(f"bind must be one of {sorted(BIND_LEVELS)}, got {bind!r}.")
        if not require_auth and bind == "none":
            # "none" bind + no auth would leave NOTHING gating the object at all (see
            # protocol.py's POLICY_PCR_ONLY comment) - PCR is the one remaining gate that
            # justifies dropping the auth value, so this opt-in only makes sense for a
            # PCR-bound slot ("machine"/"os").
            raise ValueError(
                "require_auth=False is only valid for bind='machine' or bind='os' - an "
                "unbound slot with no auth value at all would have nothing gating it.")
        if not require_auth and session:
            # "session" ("works until reboot") is only true today because the auth secret
            # lives in tmpfs, gone at reboot - that IS the expiry mechanism. machine/os PCR
            # values are deterministic given the same firmware/bootloader/kernel, so they are
            # normally IDENTICAL across an ordinary reboot: a PCR-only slot has nothing that
            # actually expires at reboot, and would keep unsealing long after the "session"
            # was supposed to end. Owner's explicit decision (2026-10-13): session always
            # keeps requiring the local secret - require_auth=False is offered only for a
            # non-session machine/os slot, where "no extra key" genuinely has no expiry
            # promise to keep in the first place.
            raise ValueError(
                "require_auth=False cannot be combined with session=True - 'session' is only "
                "meaningful because the local auth secret (tmpfs) is what expires at reboot; "
                "a PCR-only slot has nothing that actually expires then. Use session=False, "
                "or keep require_auth=True for a real session-scoped slot.")
        self.bind = bind
        self.session = bool(session)
        self.require_auth = bool(require_auth)
        self._backend = backend
        self.last_error = None
        # A short, secret-free, one-line classification of why the last unwrap() failed (e.g.
        # "policy check failed (the boot state changed)"); None when it did not fail. Carried
        # to the caller as BadPasswordOrCorruptedException.tpm_failure_reason.
        self.failure_reason = None
        # Populated by unwrap() below: slot_ids this instance has tried and found bound to the
        # OS PCR bank (sha256:4,7) but currently unsealable - see Luggage._check_tpm_os_compatibility,
        # which is what actually surfaces this to the user ("key <id> is not compatible with the
        # current OS"). A plain list, not a single flag: a caller may run this same factor
        # instance against several slots in one trial loop.
        self.os_incompatible_slot_ids = []

    def _get_backend(self) -> Tpm2Backend:
        if self._backend is None:
            self._backend = select_backend()
        if self._backend is None:
            if unsupported_platform_reason() is not None:
                raise Tpm2BackendUnavailable(unsupported_platform_reason())
            raise Tpm2BackendUnavailable(
                "No TPM access route is available (no cryptoluggage-tpmd socket, no direct "
                "/dev/tpmrm0 access, or CRYPTOLUGGAGE_NO_TPM is set).")
        return self._backend

    def new_slot_params(self) -> dict:
        # Everything this factor needs is inside the wrapped_key container itself (ROADMAP.md);
        # params stays {}, exactly like a FIDO2 slot.
        return {}

    def device_id(self):
        # The TPM is "the machine itself" - its hostname, prefixed like every other factor's
        # device_id, so `key list`'s DEVICE column reads consistently across types.
        return f"tpm:{platform.node()}"

    def label_extra(self) -> dict:
        extra = {"pcr_binding": self.bind,
                 "auth_scope": "session" if self.session else "persistent"}
        if not self.require_auth:
            # Only ever True for a PCR-bound slot (see __init__'s own guard) - the "no extra
            # key" opt-in (protocol.py's POLICY_PCR_ONLY): no local auth-secret file exists
            # for this slot at all, in either scope. Omitted (not written as False) for an
            # ordinary slot, so every already-enrolled slot predating this feature still
            # reads as "requires auth" by simple absence, with no migration needed.
            #
            # Known, accepted asymmetry from this omission: find_matching_slot's generic
            # "all(slot.get(k) == v for k, v in wanted.items())" check only compares the keys
            # WANTED present in wanted, so a require_auth=True factor's wanted dict (which
            # omits this key) can report "already enrolled" against an existing
            # require_auth=False slot that otherwise matches bind/session - a label-only
            # false-positive on a courtesy UX check, not the actual unlock path (unwrap()
            # itself always re-derives requires_auth from the CONTAINER being tried, never
            # from this factor's own construction, so the real unlock/enroll-dedup-by-real-
            # unseal step is unaffected). Not fixed: doing so would need either breaking
            # "already enrolled" detection for every pre-existing require_auth=True slot (if
            # the key were always written), or a non-generic special case outside this
            # factor-agnostic comparison - both worse than this narrow, documented imprecision.
            extra["require_auth"] = False
        if self.session:
            boot_hash = _current_boot_id_hash()
            if boot_hash is not None:
                extra["creation_boot_hash"] = boot_hash
        return extra

    @staticmethod
    def _new_auth_secret_hex() -> str:
        # 32 random bytes, hex-encoded for the wire/local-state form; the daemon hands the TPM
        # the 32 RAW bytes (a sha256-nameAlg object's authValue is capped at 32 bytes). The
        # last raw byte is kept non-zero: a real TPM strips trailing zero bytes from an
        # authValue at creation (AdjustAuthSize), so a secret ending in 0x00 could be stored
        # shorter than the value later presented for a policy/HMAC session and fail to unseal.
        while True:
            raw = secrets.token_bytes(32)
            if raw[-1] != 0:
                return raw.hex()

    def wrap(self, master_key: bytes, luggage_id, slot_id: str, slot_params: dict) -> bytes:
        backend = self._get_backend()
        profile = "unbound" if self.bind == "none" else "pcr"
        pcrs = _PCR_FOR_BIND[self.bind]
        if self.require_auth:
            auth_secret_hex = self._new_auth_secret_hex()
            # Ordering matters (ROADMAP.md): persist the auth secret, fsync'd, BEFORE the
            # sealing subprocess/RPC runs and before the keyslot row commits.
            write_local_auth_secret(luggage_id, slot_id, auth_secret_hex, self.bind, self.session)
        else:
            # The "no extra key" opt-in: no local file is written at all - nothing to lose,
            # nothing to sync, nothing to keep in tmpfs even for a session-scoped slot. PCR
            # alone is the only gate (see protocol.py's POLICY_PCR_ONLY).
            auth_secret_hex = None
        container = backend.seal(profile, pcrs, auth_secret_hex, master_key)
        protocol.validate_container(container)
        return json.dumps(container, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def _unavailable_reason() -> str:
        """Why no backend exists, from what is observable: the device file's state."""
        if unsupported_platform_reason() is not None:
            return unsupported_platform_reason()
        if not os.path.exists("/dev/tpmrm0"):
            return "no TPM found (/dev/tpmrm0 is missing) and cryptoluggage-tpmd is not reachable"
        if not os.access("/dev/tpmrm0", os.R_OK | os.W_OK):
            return "no access to /dev/tpmrm0 and cryptoluggage-tpmd is not reachable"
        return "no usable TPM access route"

    @staticmethod
    def _daemon_error_reason(text: str) -> str:
        """Map cryptoluggage-tpmd's closed wire error codes (never a secret) to a short line."""
        if "tpm_unavailable" in text:
            from cryptoluggage.tpmd import tpm_ops
            return (tpm_ops.TOOLS_MISSING_DETAIL if "tpm2-tools" in text
                    else "the TPM is unavailable to cryptoluggage-tpmd")
        for code, reason in (("rate_limited", "cryptoluggage-tpmd is rate limiting attempts, wait and retry"),
                             ("busy", "cryptoluggage-tpmd is busy, retry"),
                             ("timeout", "the TPM operation timed out"),
                             ("internal", "cryptoluggage-tpmd reported an internal error")):
            if code in text:
                return reason
        return "cryptoluggage-tpmd did not unseal"

    @staticmethod
    def _refusal_reason(container: dict, backend) -> str:
        kind = getattr(backend, "last_failure", None)
        if kind == "timeout":
            return "the TPM operation timed out"
        if kind == "tool_missing":
            return "tpm2-tools not installed: sudo apt install tpm2-tools"
        if kind == "device":
            return "no access to /dev/tpmrm0"
        if not protocol.is_pcr_bound(container):
            return "authorization failed (the local key does not match)"
        if protocol.container_requires_auth(container):
            reason = ("policy check failed (the boot state changed, or the local key does not "
                      "match)")
        else:
            reason = "policy check failed (the boot state changed)"
        hint = boot_media.refusal_hint()
        return f"{reason}; {hint}" if hint else reason

    def unwrap(self, wrapped: bytes, luggage_id, slot_id: str, slot_params: dict):
        """Never raises - always None (an ordinary miss/refusal) or the master key. See
        Tpm2BackendUnavailable's docstring for why "no backend" is recorded to last_error
        without going through the noisier exception path."""
        self.failure_reason = None
        try:
            container = json.loads(wrapped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(container, dict):
            return None
        if container.get("t") != protocol.CONTAINER_TYPE:
            return None              # another slot type's container (e.g. a passkey): not malformed, just not ours
        try:
            protocol.validate_container(container)
        except protocol.ProtocolError as ex:
            self.last_error = f"Malformed TPM container: {ex}"
            self.failure_reason = "the TPM keyslot is malformed"
            return None

        if protocol.container_requires_auth(container):
            auth_secret_hex = read_local_auth_secret(luggage_id, slot_id)
            if auth_secret_hex is None:
                self.last_error = (
                    "No local TPM auth secret for this Luggage on this machine/session - this "
                    "slot was likely enrolled elsewhere, or `key add --tpm-session` has expired "
                    "since reboot.")
                self.failure_reason = ("this machine has no local key for the TPM keyslot (enrolled "
                                       "elsewhere, or the session expired at reboot)")
                return None
        else:
            # POLICY_PCR_ONLY (the "no extra key" opt-in, protocol.py): nothing to read, by
            # design - PCR alone is the only gate, so there is no local file whose absence
            # could even mean anything here.
            auth_secret_hex = None

        try:
            backend = self._get_backend()
        except Tpm2BackendUnavailable as ex:
            self.last_error = str(ex)
            self.failure_reason = self._unavailable_reason()
            return None

        try:
            plaintext = backend.unseal(container, auth_secret_hex)
        except Tpm2BackendUnavailable as ex:
            self.last_error = str(ex)
            self.failure_reason = "cryptoluggage-tpmd is not reachable"
            return None
        except KeyslotError as ex:
            self.last_error = str(ex)
            self.failure_reason = self._daemon_error_reason(str(ex))
            return None
        except Exception as ex:
            # "Never raises" means never: an unexpected backend failure is an ordinary miss
            # with a one-line reason, exactly what the unlock trial loop would record anyway.
            self.last_error = f"{type(ex).__name__}: {str(ex).splitlines()[0] if str(ex) else ''}"
            self.failure_reason = "unexpected error talking to the TPM"
            return None
        if plaintext is None:
            self.last_error = "The TPM refused to unseal this slot (wrong auth secret or PCR state changed)."
            self.failure_reason = self._refusal_reason(container, backend)
            # container["pcrs"] is cleartext structural metadata (validated above), not a
            # cryptoluggage secret - it is intrinsic to the TPM object itself (the policy the
            # TPM enforces), so this is knowable regardless of whether the unseal above
            # succeeded. A PCR-bound slot that still has its local auth secret (we got past the
            # check above) but is refused anyway is, in practice, almost always this exact
            # case: the kernel/bootloader/Secure Boot measurement moved since enrollment, not a
            # wrong secret - see Luggage._check_tpm_os_compatibility, which is what turns this
            # into the user-facing "key <id> is not compatible with the current OS" message.
            if container.get("pcrs") == protocol.PCR_OS:
                self.last_error = (
                    f"Keyslot {slot_id} is bound to the OS PCR bank (sha256:4,7) and the TPM "
                    "refused to unseal it - the current kernel/bootloader/Secure Boot "
                    "measurement no longer matches what was recorded at enrollment (most often "
                    "a kernel/bootloader update). Re-enroll it (key remove, then key add --tpm-machine or "
                    "--tpm-os) once a working unlock method is available.")
                self.os_incompatible_slot_ids.append(slot_id)
            return None
        if len(plaintext) != LuggageAEAD.key_length_bytes:
            self.last_error = "TPM unsealed a value of the wrong length."
            self.failure_reason = "the TPM returned an unexpected value"
            return None
        return plaintext

    def find_matching_slot(self, luggage) -> "str | None":
        """The "already enrolled" check (ROADMAP.md's fix), as the CLI's pre-confirmation
        courtesy check: a slot this factor CAN unseal (a real unseal, on this machine, with the
        local auth secret) AND whose decrypted label matches this factor's OWN label_extra()
        exactly - the same rule Luggage.enroll_keyslot enforces. Not "any slot this factor
        happens to be able to open" (which would refuse a legitimate second TPM slot at a
        different PCR level), and not "any slot whose label merely matches" either (found in
        review: a label-only comparison refused re-trusting a machine whose earlier slot was
        dead - enrolled on another machine, or lapsed after a PCR change - the very case the
        library rule deliberately allows).
        """
        wanted = self.label_extra()
        unsealable = set(luggage._find_all_keyslots_for_factor(self))
        for slot in luggage.list_keyslots():
            if slot.get("slot_id") not in unsealable or slot.get("type") != self.slot_type:
                continue
            if all(slot.get(k) == v for k, v in wanted.items()):
                return slot.get("slot_id")
        return None


# Registers "tpm2" as a recognized slot type (ROADMAP.md item 3) purely by import side effect -
# this module is only ever imported lazily (see Luggage._open), so KEYSLOT_FACTOR_TYPES never
# gains this entry on a code path with no TPM slot involved at all.
_luggage_module.KEYSLOT_FACTOR_TYPES[Tpm2Factor.slot_type] = Tpm2Factor
