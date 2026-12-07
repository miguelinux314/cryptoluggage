"""Wire protocol for cryptoluggage-tpmd (ROADMAP.md Workstream E), and the frozen TPM object
shapes it will ever build (ROADMAP.md Workstream D's container). Imported by both the daemon
(server.py) and the client (cryptoluggage.tpm_keyslot's DaemonBackend) so the two can never
drift apart - there is exactly one copy of every constant and validation rule here.

Nothing in this module talks to a socket or a subprocess: it is pure, side-effect-free framing
and validation, safe to import unconditionally (no tpm2-tools, no daemon, no socket needed).
"""

import base64
import json
import re

PROTOCOL_VERSIONS = frozenset({1})
CURRENT_PROTOCOL_VERSION = 1

MAX_FRAME_BYTES = 16 * 1024
_LENGTH_PREFIX_BYTES = 4

SOCKET_PATH = "/run/cryptoluggage-tpmd.sock"

CONTAINER_VERSION = 1
CONTAINER_TYPE = "tpm2-sealed"

# --- Frozen TPM object shapes (ROADMAP.md Workstream D's container) --------------------------
# Every one of these is a fixed constant on the daemon side - a client can only choose "profile"
# (unbound vs pcr) and, for "pcr", which of the two literal PCR selections to bind to. There is
# no field through which a caller can ask for anything else.

PRIMARY_HIERARCHY = "o"
PRIMARY_TEMPLATE = "ecc256:null:aes128cfb"
PRIMARY_NAME_ALG = "sha256"
PRIMARY_ATTRIBUTES = "restricted|decrypt|fixedtpm|fixedparent|sensitivedataorigin|userwithauth"

OBJECT_NAME_ALG = "sha256"
# noda on BOTH: a failed-auth counter is chip-wide, so an un-exempted object risks tripping
# dictionary-attack lockout for every DA-protected object on the chip, not just this one.
OBJECT_ATTRIBUTES_UNBOUND = "fixedtpm|fixedparent|userwithauth|noda"
# userwithauth CLEARED on the PCR-bound object: the policy (PCR + auth value) is the only route.
OBJECT_ATTRIBUTES_PCR = "fixedtpm|fixedparent|noda"

POLICY_UNBOUND = []
POLICY_PCR = ["pcr", "authvalue"]
# PCR-only, no auth value at all (2026-10-13, owner's explicit design decision - "if you are
# booting this PCR you are good to go, ideally with no extra key"): the object carries no
# password of any kind (nothing is even written to it at seal time) - satisfying PolicyPCR
# alone unseals it. This is a deliberate, explicit opt-in (never the default - see
# validate_request's require_auth handling), NOT a relaxation of POLICY_PCR's own object
# shape: an attacker who can reach the TPM while it happens to be in the right boot state can
# unseal with nothing else, by design - see ROADMAP.md's "PCR-only TPM keyslots" entry for the
# full threat-model discussion (this trades the "also needs a locally-held secret" property
# for "no secret to lose/sync/leak at all", which the owner judged correctly fits a
# single-user personal machine, where that secondary secret wasn't actually buying a second
# factor against anyone who already has your own level of access anyway).
POLICY_PCR_ONLY = ["pcr"]

PCR_MACHINE = "sha256:0,1,2,3"
PCR_OS = "sha256:4,7"
ALLOWED_PCRS = frozenset({PCR_MACHINE, PCR_OS})

PROFILES = frozenset({"unbound", "pcr"})

MAX_PLAINTEXT_BYTES = 128       # a Luggage master key is 32 bytes; generous headroom kept small
MAX_CONTAINER_B64_BYTES = 8192  # pub/priv are small (a sealed 32-byte blob); defense-in-depth cap

_AUTH_SECRET_RE = re.compile(r"^[0-9a-f]{64}$")
_PCRS_RE = re.compile(r"^sha256:\d{1,2}(,\d{1,2})*$")


class ProtocolError(Exception):
    """A request/response/container did not conform to the wire protocol. Never carries raw
    caller input in its message beyond what is already validated-safe to echo (field names,
    short fixed strings) - see the daemon's own error-code framing for why."""


# Closed set of wire error codes - the ONLY strings server.py may ever put in an {"ok": false,
# "error": ...} response. Anything else is a bug caught by test.
ERROR_CODES = frozenset({
    "unsupported_version", "bad_request", "unknown_op", "rate_limited", "busy",
    "tpm_unavailable", "tpm_refused", "timeout", "internal",
})


def pack_frame(payload: dict) -> bytes:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise ProtocolError("Message too large to send.")
    return len(body).to_bytes(_LENGTH_PREFIX_BYTES, "big") + body


def unpack_frame(body: bytes) -> dict:
    """:param body: the frame's JSON bytes (length prefix already stripped/verified by the
    caller - see recv_frame). Raises ProtocolError, never any other exception type, so callers
    never need to guess which stdlib exceptions json.loads can raise."""
    try:
        msg = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as ex:
        raise ProtocolError(f"Malformed frame: {ex}") from ex
    if not isinstance(msg, dict):
        raise ProtocolError("Frame is not a JSON object.")
    return msg


def read_length_prefix(prefix: bytes) -> int:
    """:raises ProtocolError: if prefix does not encode a length within [0, MAX_FRAME_BYTES]."""
    if len(prefix) != _LENGTH_PREFIX_BYTES:
        raise ProtocolError("Short length prefix.")
    length = int.from_bytes(prefix, "big")
    if length > MAX_FRAME_BYTES:
        raise ProtocolError("Declared frame length exceeds the maximum.")
    return length


def validate_request(msg: dict) -> None:
    """Validate a client -> daemon request's SHAPE (field presence/types/enums), before any
    subprocess is ever spawned. Does not validate business logic (e.g. whether the TPM is
    reachable) - only whether this request is even well-formed enough to act on.

    :raises ProtocolError: on anything not conforming - the caller maps this to the
      "bad_request"/"unsupported_version"/"unknown_op" wire error codes.
    """
    if not isinstance(msg, dict):
        raise ProtocolError("Request is not a JSON object.")
    v = msg.get("v")
    if not isinstance(v, int) or isinstance(v, bool):
        raise ProtocolError("Missing/invalid protocol version.")
    op = msg.get("op")
    if not isinstance(op, str) or op not in ("hello", "seal", "unseal"):
        raise ProtocolError("Unknown operation.")
    if op == "hello":
        return
    if op == "seal":
        profile = msg.get("profile")
        # isinstance BEFORE the frozenset membership test, here and for pcrs below: `[...] in
        # frozenset` raises TypeError (unhashable), which is not a ProtocolError and used to
        # escape the daemon's reader thread entirely (found in review) - a client could hang
        # itself and leak its own in-flight slot with one crafted frame.
        if not isinstance(profile, str) or profile not in PROFILES:
            raise ProtocolError("Invalid or missing profile.")
        if profile == "pcr":
            pcrs = msg.get("pcrs")
            if not isinstance(pcrs, str) or pcrs not in ALLOWED_PCRS:
                raise ProtocolError("Invalid or missing pcrs selection for profile=pcr.")
        elif "pcrs" in msg:
            raise ProtocolError("pcrs is only valid for profile=pcr.")
        require_auth = msg.get("require_auth", True)
        if not isinstance(require_auth, bool):
            raise ProtocolError("require_auth must be a boolean.")
        if not require_auth and profile != "pcr":
            # "unbound" with no auth value would leave NOTHING gating the object at all - PCR
            # is the one remaining gate that justifies dropping the auth value; see
            # POLICY_PCR_ONLY's own comment.
            raise ProtocolError("require_auth=False is only valid for profile=pcr.")
        if require_auth:
            _validate_auth_secret_field(msg.get("auth_secret"))
        elif "auth_secret" in msg:
            raise ProtocolError("auth_secret must not be sent when require_auth=False.")
        _validate_plaintext_field(msg.get("plaintext"))
    elif op == "unseal":
        container = msg.get("container")
        if not isinstance(container, dict):
            raise ProtocolError("Missing/invalid container.")
        validate_container(container)
        if container_requires_auth(container):
            _validate_auth_secret_field(msg.get("auth_secret"))
        elif "auth_secret" in msg:
            raise ProtocolError(
                "auth_secret must not be sent to unseal a POLICY_PCR_ONLY container.")


def _validate_auth_secret_field(value) -> None:
    if not isinstance(value, str) or not _AUTH_SECRET_RE.match(value):
        raise ProtocolError("auth_secret must be 64 lowercase hex characters.")


def _validate_plaintext_field(value) -> bytes:
    if not isinstance(value, str):
        raise ProtocolError("plaintext must be a base64 string.")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as ex:
        raise ProtocolError("plaintext is not valid base64.") from ex
    if not raw or len(raw) > MAX_PLAINTEXT_BYTES:
        raise ProtocolError("plaintext has an invalid length.")
    return raw


def _validate_b64_field(value, name: str) -> bytes:
    if not isinstance(value, str) or len(value) > MAX_CONTAINER_B64_BYTES:
        raise ProtocolError(f"{name} is missing or too large.")
    try:
        return base64.b64decode(value, validate=True)
    except Exception as ex:
        raise ProtocolError(f"{name} is not valid base64.") from ex


def validate_container(container: dict) -> None:
    """Allow-list every field of a Workstream D container before it is allowed anywhere near a
    subprocess argv, on EITHER side (the daemon validates a client-supplied container at
    unseal; Tpm2Factor validates a daemon/local-produced container before storing or re-sending
    it). Anything not matching one of the fixed shapes below raises ProtocolError - never a
    KeyError/TypeError that could otherwise propagate out of a caller's trial-unwrap loop as an
    unexpected exception type.
    """
    if not isinstance(container, dict):
        raise ProtocolError("Container is not a JSON object.")
    if (type(container.get("v")) is not int or container.get("v") != CONTAINER_VERSION
            or container.get("t") != CONTAINER_TYPE):
        raise ProtocolError("Unrecognized container version/type.")

    primary = container.get("primary")
    if not isinstance(primary, dict):
        raise ProtocolError("Container missing 'primary'.")
    if (primary.get("hierarchy") != PRIMARY_HIERARCHY
            or primary.get("template") != PRIMARY_TEMPLATE
            or primary.get("name_alg") != PRIMARY_NAME_ALG
            or primary.get("attributes") != PRIMARY_ATTRIBUTES):
        raise ProtocolError("Container 'primary' does not match the pinned template.")

    obj = container.get("object")
    if not isinstance(obj, dict) or obj.get("name_alg") != OBJECT_NAME_ALG:
        raise ProtocolError("Container missing/invalid 'object'.")
    obj_attrs = obj.get("attributes")
    policy = container.get("policy")

    if obj_attrs == OBJECT_ATTRIBUTES_UNBOUND:
        if policy not in (POLICY_UNBOUND, None):
            raise ProtocolError("Unbound object must not carry a policy.")
        if "pcrs" in container:
            raise ProtocolError("Unbound object must not carry a pcrs selection.")
    elif obj_attrs == OBJECT_ATTRIBUTES_PCR:
        if policy not in (POLICY_PCR, POLICY_PCR_ONLY):
            raise ProtocolError(
                "PCR-bound object must carry policy == ['pcr', 'authvalue'] or (explicit "
                "opt-in only, see POLICY_PCR_ONLY) == ['pcr'] - this is the single most "
                "important structural check in this module: an object with "
                "OBJECT_ATTRIBUTES_PCR (userwithauth cleared) and a policy that is neither of "
                "these two frozen shapes could let anyone who satisfies the PCR policy alone "
                "unseal it with no further gate at all, by accident rather than the explicit, "
                "documented choice POLICY_PCR_ONLY represents (see ROADMAP.md's auth-value-"
                "gating fix and its 'PCR-only TPM keyslots' entry).")
        pcrs = container.get("pcrs")
        if not isinstance(pcrs, str) or pcrs not in ALLOWED_PCRS:
            raise ProtocolError("PCR-bound object has an invalid/missing pcrs selection.")
    else:
        raise ProtocolError("Container 'object.attributes' does not match a known shape.")

    _validate_b64_field(container.get("pub"), "pub")
    _validate_b64_field(container.get("priv"), "priv")


def is_pcr_bound(container: dict) -> bool:
    return container.get("object", {}).get("attributes") == OBJECT_ATTRIBUTES_PCR


def container_requires_auth(container: dict) -> bool:
    """False only for a POLICY_PCR_ONLY container (the explicit "no extra key" opt-in) -
    every other known shape (unbound, or PCR + authvalue) requires an auth_secret. Call only
    after validate_container has already accepted this container."""
    return container.get("policy") != POLICY_PCR_ONLY
