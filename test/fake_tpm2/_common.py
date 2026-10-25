#!/usr/bin/env python3
"""Shared logic for the fake tpm2-tools executables in this directory.

Models real TPM2 authorization semantics closely enough to make the regression tests that
matter (ROADMAP.md Workstream D/E) meaningful rather than decorative:
  - a policy digest that genuinely differs when tpm2_policyauthvalue is skipped, or when the
    PCR bank differs between seal and unseal (PCR "drift");
  - an auth check that genuinely fails when the wrong auth secret is supplied, via BOTH routes
    (direct file: auth, and the session: route PolicyAuthValue is meant to gate).

Not a real TPM: there is no actual sealed-object confidentiality against an attacker who reads
these files directly (that is real tpm2-tools' job, unmodeled here on purpose - this fake only
needs to reject the WRONG caller, the same bar test/fake_fido2.py-style fixtures are held to
elsewhere in this project). State is deterministic given a fixed fake "chip seed" so that
running the same chain twice (seal, then unseal) in the same test reproduces the same primary.
"""

import hashlib
import hmac
import json
import os
import sys

_CHIP_SEED = b"cryptoluggage-fake-tpm2-chip-seed-v1"

# The initial policy digest for a fresh TPM2 policy session is 32 zero bytes (real TPM2
# semantics: PolicySession.policyDigest starts at all-zero for the session's name_alg).
_INITIAL_POLICY_DIGEST = b"\x00" * 32


def initial_policy_digest_hex() -> str:
    return _INITIAL_POLICY_DIGEST.hex()


def pcr_state_path() -> str:
    """A fixed location next to this script (NOT an environment variable): tpm_ops.py's real
    subprocess environment is deliberately scrubbed (see its module docstring), so a fake tool
    running as a child process never sees a test's own environment variables. A test that wants
    to simulate PCR drift writes JSON directly to this path instead."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "_fake_tpm_pcr_state.json")


def pcr_bank_value(pcrs: str) -> bytes:
    """A stable fake value for a given pcr selection string (e.g. 'sha256:0,1,2,3'), read from
    a JSON file the test can mutate between seal and unseal to simulate PCR drift. Missing file
    or missing key -> a fixed default (both banks distinct from each other, deterministic)."""
    try:
        with open(pcr_state_path(), "r") as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}
    value = state.get(pcrs)
    if value is None:
        value = hashlib.sha256(b"fake-pcr-default:" + pcrs.encode()).hexdigest()
    return bytes.fromhex(value)


def die(message: str) -> None:
    sys.stderr.write(message + "\n")
    sys.exit(1)


def hmac_sha256(key: bytes, *parts: bytes) -> bytes:
    mac = hmac.new(key, digestmod=hashlib.sha256)
    for part in parts:
        mac.update(part)
    return mac.digest()


def primary_key_for(hierarchy: str, template: str, name_alg: str, attributes: str) -> bytes:
    return hmac_sha256(_CHIP_SEED, hierarchy.encode(), template.encode(), name_alg.encode(),
                        attributes.encode())


def keystream(seal_key: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hmac_sha256(seal_key, b"stream", counter.to_bytes(4, "big"))
        counter += 1
    return out[:length]


def parse_args(argv, flags_with_value, bare_flags=()):
    """A tiny getopt-alike for the fixed flag shapes tpm_ops.py actually emits - not a general
    argument parser."""
    result = {f: None for f in flags_with_value}
    bare = {f: False for f in bare_flags}
    i = 0
    positional = []
    while i < len(argv):
        arg = argv[i]
        if arg in flags_with_value:
            i += 1
            if i >= len(argv):
                die(f"Missing value for {arg}")
            result[arg] = argv[i]
        elif arg in bare:
            bare[arg] = True
        else:
            positional.append(arg)
        i += 1
    result.update(bare)
    result["_positional"] = positional
    return result


def read_auth_spec(spec: str):
    """Parse a -p argument: 'file:<path>', 'session:<ctxpath>+file:<authpath>', or (2026-10-13,
    the POLICY_PCR_ONLY "no extra key" opt-in - no PolicyAuthValue step at all, so nothing to
    present) a bare 'session:<ctxpath>' with no file part at all - returns auth_path=None for
    that case, never dies on it."""
    if spec.startswith("session:"):
        rest = spec[len("session:"):]
        session_path, _, auth_part = rest.partition("+file:")
        return "session", session_path, (auth_part or None)
    if spec.startswith("file:"):
        return "file", None, spec[len("file:"):]
    die(f"Unsupported auth spec: {spec!r}")


# nameAlg -> maximum authValue size (the digest size), as a real TPM enforces at TPM2_Create.
MAX_AUTH_VALUE_BYTES = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}


def read_auth_value(path: str) -> bytes:
    """The RAW bytes of a `file:` auth, exactly as tpm2-tools' own loader takes them - no
    decoding, no stripping (a trailing newline would be part of the auth value on a real
    chip too)."""
    return read_bytes(path)


def read_bytes(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as f:
        return f.read()


def write_json(path: str, obj: dict) -> None:
    with open(path, "w") as f:
        json.dump(obj, f)


def read_json(path: str) -> dict:
    with open(path, "r") as f:
        return json.load(f)
