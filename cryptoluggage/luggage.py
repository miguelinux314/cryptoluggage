#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cryptoluggage for python 3

"""
__author__ = "Miguel Hernández-Cabronero <miguel.hernandez@uab.cat>"
__date__ = "08/02/2020"

import base64
import binascii
import datetime
import fnmatch
import hashlib
import hmac
import io
import json
import os
import pickle
import platformdirs
import portalocker
import re
import secrets
import shutil
import sortedcontainers
import sqlite3
import stat
import struct
import sys
import tempfile
import time
import uuid
import warnings
import weakref
from typing import Union
# Cryptography specific imports
import cryptography.fernet
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hmac import HMAC
from portalocker.exceptions import AlreadyLocked

from . import model

# A passphrase can be a plain str (as always), or an already-bytes-like buffer (bytes/
# bytearray) obtained without ever forming an immutable str, so the caller can zero it after
# use - see README's memory-hygiene notes and cryptoluggage.__main__.getpass_bytes.
Passphrase = Union[str, bytes, bytearray]


class RepeatedNameError(Exception):
    """Raised when a repeated name is repeated, and that is not allowed.
    """
    pass


class BadPathException(Exception):
    """Raised when a path is not correct.
    """
    pass


class OverwriteRefuseError(Exception):
    """Raised when an insertion is refused because it would overwrite
    an existing file."""

    def __init__(self, name, path):
        super().__init__(f"Insertion of '{name}' into '{path}' refused: "
                         f"a file or directory with that name already exists.")
        self.name, self.path = name, path


def _write_new_plaintext_file(path, data: bytes, overwrite: bool = False):
    """Write data to path with 0o600 permissions.
    :param overwrite: if False (the default) and path already exists, raise
      OverwriteRefuseError instead of overwriting it.
    """
    if not overwrite and os.path.exists(path):
        raise OverwriteRefuseError(os.path.basename(path), path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as output_file:
        output_file.write(data)


class InvalidLuggageParamsError(Exception):
    """Raised when a Luggage's stored KDF parameters (salt, iteration count) are missing,
    malformed, or out of the accepted range."""
    pass


class LuggageInUseError(Exception):
    """A luggage is being accessed, but it is already being
    open by another instance.
    """
    pass


class LuggageClosedError(Exception):
    """A luggage was used after being closed
    """


class BadPasswordOrCorruptedException(Exception):
    """Attempted opening a luggage with the wrong password, or the file is
    corrupted.
    """
    pass


def _derive_master_key_bytes(password, luggage_params: "LuggageParams", length: int) -> bytes:
    """Derive length raw key bytes from password, using whichever KDF luggage_params.kdf
    selects ("pbkdf2" or "argon2id"). Shared by LuggageFernet and LuggageAEAD so both formats
    can use either KDF (the two are independent axes - see LuggageParams.kdf).

    :param password: a str (encoded to UTF-8 bytes here, as before), or an already-bytes-like
      object (bytes/bytearray) which is passed straight to the KDF with no extra copy. Passing
      bytes/bytearray (e.g. from a caller that captured the passphrase without ever forming an
      immutable str, so it can be explicitly zeroed afterward - see README's memory-hygiene
      notes) is what makes that zeroing meaningful: encoding a str here would defeat it by
      creating a fresh, unscrubbable copy anyway.
    """
    password_bytes = password.encode("utf-8") if isinstance(password, str) else password
    if luggage_params.kdf == "argon2id":
        kdf = Argon2id(
            salt=luggage_params.master_key_salt,
            length=length,
            iterations=luggage_params.argon2_time_cost,
            lanes=luggage_params.argon2_parallelism,
            memory_cost=luggage_params.argon2_memory_cost_kib)
    else:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=luggage_params.master_key_salt,
            iterations=luggage_params.master_key_iterations,
            backend=default_backend())
    return kdf.derive(password_bytes)


class LuggageFernet(cryptography.fernet.Fernet):
    """Adaptation of cryptography's Fernet tweaked for privacy,
     compactness and speed (no going back and forth to and from base64)
     """

    def __init__(self, key, backend=None):
        super().__init__(key, backend=backend)
        # The raw (pre-base64) 32-byte master key, mirroring LuggageAEAD.key - lets
        # format-version-agnostic features (e.g. the signing primitive) derive their own
        # domain-separated sub-keys via HKDF the same way regardless of format_version.
        self.raw_key = base64.urlsafe_b64decode(key.encode("utf-8") if isinstance(key, str) else key)

    def encrypt_binary(self, data, erase_time=True):
        """Encrypt data and return bytes, without converting to Base64.
        """
        current_time = time.time() if not erase_time else 0
        iv = secrets.token_bytes(16)
        return self._encrypt_from_parts_no_base64(data, current_time, iv)

    def decrypt_binary(self, token):
        """Decrypt token and return the plaintext bytes. Nothing in this class compresses
        data before encrypting it - "compressed" here was stale/inaccurate wording left over
        from elsewhere; there is no compression step in this path at all.
        """
        if not isinstance(token, bytes):
            raise TypeError("token must be bytes.")

        # (No base64 decryption)
        data = token
        if not data or data[0] != 0x80:
            raise BadPasswordOrCorruptedException()

        h = HMAC(self._signing_key, hashes.SHA256())

        h.update(data[:-32])
        try:
            h.verify(data[-32:])
        except InvalidSignature:
            raise BadPasswordOrCorruptedException()

        iv = data[9:25]
        ciphertext = data[25:-32]
        decryptor = Cipher(
            algorithms.AES(self._encryption_key), modes.CBC(iv)).decryptor()
        plaintext_padded = decryptor.update(ciphertext)
        try:
            plaintext_padded += decryptor.finalize()
        except ValueError:
            raise BadPasswordOrCorruptedException()
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()

        unpadded = unpadder.update(plaintext_padded)
        try:
            unpadded += unpadder.finalize()
        except ValueError:
            raise BadPasswordOrCorruptedException()
        return unpadded

    @classmethod
    def key_from_password(cls, password: "Passphrase", luggage_params: "LuggageParams") -> bytes:
        return base64.urlsafe_b64encode(_derive_master_key_bytes(password, luggage_params, 32))

    def _encrypt_from_parts_no_base64(self, data, current_time, iv):
        """Copy-and-paste from fernet.Fernet, save for the return
        """
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes.")

        padder = padding.PKCS7(algorithms.AES.block_size).padder()
        padded_data = padder.update(data) + padder.finalize()
        encryptor = Cipher(
            algorithms.AES(self._encryption_key), modes.CBC(iv)).encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        basic_parts = (
                b"\x80" + struct.pack(">Q", current_time) + iv + ciphertext
        )

        h = HMAC(self._signing_key, hashes.SHA256())
        h.update(basic_parts)
        hmac = h.finalize()

        return basic_parts + hmac


class LuggageAEAD:
    """AES-256-GCM based encryption used by format_version >= 2 Luggages.

    Unlike LuggageFernet (format_version 1), every token is authenticated with associated
    data (AAD) binding it to the specific row id, role (secrets/root/manifest/file) and
    format_version it was written for. Decrypting a token under a different id/role/version
    than the one it was encrypted with fails authentication instead of silently succeeding -
    this is what stops swap, role-confusion and id-reuse attacks that format_version 1's
    per-token-only MAC cannot detect (see ROADMAP.md item 7 / SECURITY-REVIEW finding 2).
    """
    key_length_bytes = 32
    nonce_length_bytes = 12

    def __init__(self, key: bytes):
        if not isinstance(key, (bytes, bytearray)) or len(key) != self.key_length_bytes:
            raise ValueError(f"key must be {self.key_length_bytes} bytes.")
        self.key = bytes(key)
        self._aesgcm = AESGCM(self.key)

    def encrypt_binary(self, data: bytes, aad: bytes, nonce: bytes = None) -> bytes:
        """Encrypt data (bytes) authenticated with aad (bytes) and return nonce || ciphertext.

        :param nonce: if None (the default), a fresh random nonce is generated - safe as long
          as this key is not used for an extremely large number of encryptions (see
          ROADMAP.md's nonce-safety item). Callers that maintain their own never-repeating,
          durably-persisted counter for this key (core content encryption, the signing
          primitive) should pass an explicit nonce derived from it instead, removing the
          random-nonce volume ceiling entirely for that use. Never reuse a (key, nonce) pair.
        """
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes.")
        if nonce is None:
            nonce = secrets.token_bytes(self.nonce_length_bytes)
        elif len(nonce) != self.nonce_length_bytes:
            raise ValueError(f"nonce must be {self.nonce_length_bytes} bytes, got {len(nonce)}.")
        ciphertext = self._aesgcm.encrypt(nonce, data, aad)
        return nonce + ciphertext

    def decrypt_binary(self, token: bytes, aad: bytes) -> bytes:
        """Decrypt a token produced by encrypt_binary, verifying it against aad (bytes).
        :raises BadPasswordOrCorruptedException: if the token is malformed, the passphrase is
          wrong, or the token was not encrypted with this exact aad (wrong id/role/version).
        """
        if not isinstance(token, bytes):
            raise TypeError("token must be bytes.")
        if len(token) < self.nonce_length_bytes:
            raise BadPasswordOrCorruptedException()
        nonce, ciphertext = token[:self.nonce_length_bytes], token[self.nonce_length_bytes:]
        try:
            return self._aesgcm.decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise BadPasswordOrCorruptedException()

    @staticmethod
    def make_aad(token_id: int, role: str, format_version: int) -> bytes:
        return f"{token_id}|{role}|{format_version}".encode("utf-8")

    @classmethod
    def key_from_password(cls, password: "Passphrase", luggage_params: "LuggageParams") -> bytes:
        return _derive_master_key_bytes(password, luggage_params, cls.key_length_bytes)


class KeyslotError(Exception):
    """Raised when a keyslot operation cannot be carried out as asked - e.g. enrolling a
    factor that is already enrolled, revoking a slot that does not exist, or revoking the
    last remaining slot (which would brick the Luggage). Never used for "this factor does
    not open this Luggage": a wrong passphrase/absent device surfaces as
    BadPasswordOrCorruptedException, exactly as it does for a non-envelope Luggage."""
    pass


# --- Envelope encryption / keyslots ---------------------------------------------------------
#
# LUKS-style envelope encryption (see ROADMAP.md's "Hardware-key-backed master secret" item).
# An envelope Luggage's master key is a genuinely random, independent symmetric key - NOT
# derived from the passphrase - and is stored, wrapped, once per enrolled "keyslot". Each
# keyslot supplies its own key-encryption key (KEK) from some independent factor: a passphrase
# today, a FIDO2 device's hmac-secret response or a TPM-unsealed blob in later workstreams.
# Any single enrolled keyslot unlocks the same Luggage on its own, and enrolling/revoking one
# never touches the content rows, because the master key itself never changes.
#
# Everything below is deliberately factor-agnostic: adding a hardware keyslot type later means
# writing one more KeyslotFactor subclass and registering it, with no change to the wrapping,
# storage, unlock-trial, or integrity machinery.

# Domain-separation constants for the two independently-encrypted fields of a keyslot. They
# are hashed into fixed-length AAD blocks (never raw-concatenated with variable-length values -
# see _signature_aad for the same reasoning).
_KEYSLOT_WRAP_DOMAIN = b"cryptoluggage-keyslot-wrap-v1"
_KEYSLOT_LABEL_DOMAIN = b"cryptoluggage-keyslot-label-v1"


def _keyslot_wrap_aad(luggage_id, slot_id: str, slot_type: str) -> bytes:
    """AAD binding a wrapped master key to this Luggage, this slot and this slot type.

    Deliberately does NOT include format_version (unlike the label's AAD below): a future
    on-disk format upgrade must never invalidate an existing wrap, or upgrading the format
    would mean "revoke and re-enroll every hardware/TPM keyslot whose device isn't physically
    at hand right now" just to keep them working - a lockout footgun for exactly the keyslot
    types this design exists to support. Nothing is lost by leaving it out: the wrapped value
    is a raw key, with no format-dependent interpretation of its own.
    """
    return (hashlib.sha256(_KEYSLOT_WRAP_DOMAIN).digest()
            + hashlib.sha256((luggage_id or "").encode("utf-8")).digest()
            + hashlib.sha256(slot_id.encode("utf-8")).digest()
            + hashlib.sha256(slot_type.encode("utf-8")).digest())


def _keyslot_label_aad(luggage_id, slot_id: str, format_version: int) -> bytes:
    """AAD for a keyslot's label (encrypted under the master key, readable only once the
    Luggage is already unlocked by any slot). Unlike the wrap AAD, this one DOES include
    format_version, exactly like every content row's AAD: the label is ordinary
    master-key-encrypted data, rewritten by the same format upgrade that rewrites every other
    row, so binding it to the format costs nothing and keeps it consistent with the rest."""
    return (hashlib.sha256(_KEYSLOT_LABEL_DOMAIN).digest()
            + hashlib.sha256((luggage_id or "").encode("utf-8")).digest()
            + hashlib.sha256(slot_id.encode("utf-8")).digest()
            + hashlib.sha256(str(format_version).encode("utf-8")).digest())


class KeyslotFactor:
    """An independent way of supplying one keyslot's key-encryption key (KEK).

    Subclasses exist per keyslot type: PassphraseFactor today; FIDO2 (hmac-secret) and TPM
    factors are separate, later workstreams that plug in here without touching anything else.
    A factor is a *capability*, not an identity - it is never matched against a slot by any
    plaintext identifier. Unlocking tries the factor's KEK against each enrolled slot's
    wrapped key in turn and takes whichever one authenticates (the same trial approach LUKS
    uses), so no device/key identification ever needs to be stored in the clear.

    Subclasses must provide:
      - slot_type: the string stored as the slot's "type".
      - kek(luggage_id, slot_params): the 32 bytes wrapping/unwrapping this slot's copy of the
        master key. luggage_id is the per-Luggage challenge for challenge-response factors
        (each Luggage therefore gets an independent KEK from the same physical device);
        slot_params is whatever new_slot_params() stored for this slot (e.g. a passphrase
        slot's KDF settings), so an existing slot is always unwrapped with the parameters it
        was actually enrolled with.
      - new_slot_params(): the per-slot public parameters to store when enrolling THIS factor.
      - device_id(): a stable fingerprint of the physical device behind this factor, or None
        for factors with no device (a passphrase). For a challenge-response device this is the
        empty-challenge response - the same PRF as the KEK, domain-separated purely by the
        challenge, so it is constant across every Luggage that device ever touches while the
        KEK differs per Luggage. It is stored ONLY inside the encrypted label, never in
        plaintext.
    """
    slot_type = None

    def kek(self, luggage_id, slot_params: dict) -> bytes:
        raise NotImplementedError

    def new_slot_params(self) -> dict:
        raise NotImplementedError

    def device_id(self):
        return None


class PassphraseFactor(KeyslotFactor):
    """The passphrase keyslot: KEK = KDF(passphrase, this slot's own KDF parameters).

    Every passphrase slot carries its own salt and KDF settings, independent of the Luggage's
    plaintext params row (which, for an envelope Luggage, no longer derives anything by
    itself) and of every other slot - so two passphrase slots can even use different KDFs.
    """
    slot_type = "passphrase"

    def __init__(self, passphrase: "Passphrase", params: "LuggageParams" = None):
        """:param params: the KDF settings to use when ENROLLING this factor (a fresh salt is
          generated unless params carries one). Ignored when unwrapping an existing slot,
          which always uses the parameters stored in that slot. Defaults to this
          cryptoluggage version's strongest KDF settings (LuggageParams' own defaults)."""
        self.passphrase = passphrase
        self.params = params if params is not None else LuggageParams()

    @staticmethod
    def _params_from_slot(slot_params: dict) -> "LuggageParams":
        """Rebuild a LuggageParams from a slot's stored KDF parameters.

        These are stored as a verbatim subset of LuggageParams.dumps()'s own output (salt,
        iteration count, kdf, argon2 settings) and read back through LuggageParams.loads(),
        rather than via a hand-picked, per-field copy: a hand-rolled subset is exactly how a
        pbkdf2 slot's iteration count (or an argon2 slot's memory cost) silently goes missing
        and derives the wrong KEK, surfacing as an unexplainable "wrong passphrase".
        """
        if not isinstance(slot_params, dict):
            raise KeyslotError("Keyslot parameters are not a JSON object.")
        try:
            return LuggageParams.loads(json.dumps(slot_params))
        except InvalidLuggageParamsError as ex:
            raise KeyslotError(f"Invalid keyslot KDF parameters: {ex}") from ex

    def kek(self, luggage_id, slot_params: dict) -> bytes:
        return _derive_master_key_bytes(
            self.passphrase, self._params_from_slot(slot_params), LuggageAEAD.key_length_bytes)

    def new_slot_params(self) -> dict:
        # A verbatim subset of LuggageParams' own serialization - see _params_from_slot.
        # format_version/luggage_id are dropped: they say nothing about key derivation, and
        # keeping a stale copy of either inside a slot would only invite confusion with the
        # real (params row) values.
        params_dict = json.loads(self.params.dumps())
        params_dict.pop("format_version", None)
        params_dict.pop("luggage_id", None)
        return params_dict


# Keyslot types this cryptoluggage version can build a factor for, by their on-disk "type"
# string. A slot whose type is not listed here is simply skipped when trying to unlock (an
# older cryptoluggage opening a Luggage that also has a newer keyslot type enrolled must keep
# working through whatever slot it does understand), never treated as corruption.
KEYSLOT_FACTOR_TYPES = {PassphraseFactor.slot_type: PassphraseFactor}


class LuggageIntegrityError(Exception):
    """Raised (format_version >= 2 only) when the authenticated manifest does not match the
    Luggage's actual on-disk rows - e.g. a row was deleted, or an extra row was injected,
    by someone with write access to the file but not the passphrase."""
    pass


class PossibleRollbackDetected(Exception):
    """Raised (format_version >= 2 only, and only once this Luggage has a luggage_id - see
    item 16) when this Luggage's current manifest generation is LOWER than the generation
    recorded in this machine's local, signed rollback-detector record for this luggage_id
    (see _check_and_update_rollback_detector) - and that record still verifies under the
    current passphrase.

    Unlike LuggageIntegrityError (an in-file authenticated fact - always a hard failure),
    this is a LOCAL trust anchor, not a cryptographic guarantee: it only catches the whole
    .lug file being replaced with an older, complete, validly-encrypted backup, and only if
    this machine has genuinely recorded a newer generation before - which happens at open
    time (and right after a re-key), not on every write, so a rollback to a generation
    between two writes of the same still-open session is only caught on the NEXT open, not
    immediately. A MISSING or unverifiable local record (new machine, cleared local state, or
    a legitimate passphrase change since it was last written) never raises this - there is
    simply nothing reliable to compare against, so a fresh record is written silently and
    becomes the new baseline; only a record that verifies AND reports a higher generation
    does. There are legitimate reasons to see this (the user intentionally restored an old
    backup) as well as illegitimate ones (someone with write access to the file, but not the
    passphrase, rolled it back) - callers that can ask a human should do so (see cl open's
    confirmation prompt) rather than treating this as unconditionally fatal.
    """

    def __init__(self, path, current_generation, recorded_generation):
        super().__init__(
            f"Possible rollback detected for {path}: this Luggage's current generation "
            f"({current_generation}) is behind the generation previously seen on this "
            f"machine ({recorded_generation}). This could mean the file was replaced "
            f"with an older backup - intentionally, or by someone with write access to it "
            f"but not the passphrase.")
        self.path = path
        self.current_generation = current_generation
        self.recorded_generation = recorded_generation


class LuggageParams:
    """Parameters employed in a Luggage
    """
    default_salt_legth_bytes = 24
    min_salt_length_bytes = 16
    max_salt_length_bytes = 64
    min_iterations = 1
    max_iterations = 10_000_000
    # format_version 1: the original format (Fernet-derived AES-128-CBC+HMAC, no id/role
    #   binding, pickled secrets/tree). A file with no format_version field at all (every
    #   Luggage predating this field) is treated as v1 too. Permanently supported for reading
    #   and writing - see ROADMAP.md's backward-compatibility strategy: the guarantee is that
    #   a file created today keeps opening forever, not that create_new's own default stays
    #   pinned to whatever the newest format happened to be when it shipped.
    # format_version 2: AES-256-GCM, every token's AAD binds it to its row id, role and
    #   format_version, plus an authenticated manifest (row id -4) recording the current
    #   generation and the set of valid content-row ids - see LuggageAEAD and
    #   Luggage._verify_manifest_matches_disk.
    # NOTE: format_version itself, like master_key_salt/master_key_iterations, lives in the
    # plaintext, unauthenticated params row ("Parameters are public - no password", see
    # _save_params). For a v2 Luggage this is closed by binding format_version into every
    # token's AAD (see LuggageAEAD.make_aad): flipping format_version back to 1 on a v2 file's
    # params row makes every v2 token fail to decrypt (AAD mismatch) rather than silently
    # falling back to unauthenticated v1 semantics.
    # current_format_version/default_kdf are the strongest format/KDF this cryptoluggage
    # version supports - what create_new()/cl create use when the caller doesn't ask for a
    # specific one. Intentionally a moving target across releases (bump it whenever a new
    # format_version or KDF ships, as this one did going from v1-only to v2 in v4.0.0) -
    # nothing about opening an existing Luggage depends on this constant, only on
    # supported_format_versions/supported_kdfs staying a superset of every format ever shipped.
    current_format_version = 2
    supported_format_versions = (1, 2)

    # Key derivation function. Independent of format_version (it only affects how the master
    # key is derived from the passphrase, not how tokens are subsequently encrypted), so an
    # existing format_version 1 Luggage can move to Argon2id via change_passphrase without
    # also moving to format_version 2, and vice versa.
    # "pbkdf2" (absent = every Luggage predating this field): PBKDF2-HMAC-SHA256, time-hard
    #   only - cheap to parallelize on GPU/ASIC hardware. Permanently supported; no longer
    #   create_new's default (see default_kdf below) - opt into it explicitly via
    #   create_new(..., kdf="pbkdf2") if you specifically want it (e.g. a constrained device).
    # "argon2id": memory-hard (see LuggageAEAD/LuggageFernet.key_from_password), resists
    #   parallel brute force much better. Defaults (2 GiB / t=1 / p=4) follow RFC 9106's
    #   "first recommended option" (the profile for when memory is not constrained) rather
    #   than OWASP's Password Storage Cheat Sheet numbers, which are calibrated for a server
    #   handling many concurrent logins under a bounded RAM budget - cryptoluggage has no such
    #   constraint (one local, interactive, single operation), and offline attacker resistance
    #   for long-lived secrets benefits more from higher memory cost than from more iterations.
    #   Deliberately NOT tuned for constrained platforms (Raspberry Pi, embedded, mobile) right
    #   now - revisit these defaults if such a platform becomes an actual target.
    default_kdf = "argon2id"
    supported_kdfs = ("pbkdf2", "argon2id")
    default_argon2_memory_cost_kib = 2 * 1024 * 1024  # 2 GiB
    default_argon2_time_cost = 1
    default_argon2_parallelism = 4
    min_argon2_memory_cost_kib = 8 * 1024  # 8 MiB: RFC 9106's stated absolute minimum
    max_argon2_memory_cost_kib = 8 * 1024 * 1024  # 8 GiB: generous ceiling, bounds DoS on open
    min_argon2_time_cost = 1
    max_argon2_time_cost = 10
    min_argon2_parallelism = 1
    max_argon2_parallelism = 8

    # A plain 32-hex-char uuid4().hex - nothing else is accepted, since this value is used to
    # build a local filesystem path (the rollback-anchor file, item 16); a permissive format
    # here would open a path-traversal hole for a tampered (unauthenticated - see below)
    # luggage_id field.
    luggage_id_pattern = re.compile(r"^[0-9a-f]{32}$")

    # Envelope encryption (see KeyslotFactor and Luggage.enable_envelope). None/absent means
    # "no envelope": the master key is derived straight from the passphrase via the fields
    # above, exactly as every Luggage did before this feature, and keeps doing forever.
    # envelope_version 1 means the master key is instead a random key wrapped in the keyslot
    # row (Luggage.keyslots_id), and master_key_salt/master_key_iterations/kdf/argon2_* in
    # this row derive nothing at all - each keyslot carries its own KDF parameters.
    # Deliberately a separate axis from format_version, exactly like kdf: activating an
    # envelope is a per-Luggage property of how the master key is stored, not a change to how
    # rows are encrypted, so it needs no format_version bump and an envelope Luggage stays
    # readable by the same code path at either format_version.
    current_envelope_version = 1
    supported_envelope_versions = (1,)

    def __init__(self, master_key_salt=None, master_key_iterations=1000000, format_version=None,
                 kdf=None, argon2_memory_cost_kib=None, argon2_time_cost=None,
                 argon2_parallelism=None, luggage_id=None, envelope_version=None):
        """
        :param master_key_salt: salt used for deriving the master key. If none, secrets.token_bytes is called
        :param master_key_iterations: number of iterations used to derive the master key from a
          password when kdf is "pbkdf2".
        :param format_version: on-disk format version. If None, defaults to
          current_format_version (the strongest format this cryptoluggage version supports).
          Only present to let later format changes distinguish old Luggages (format_version
          absent or 1) from new ones.
        :param kdf: "pbkdf2" or "argon2id" (default). Independent of format_version.
        :param argon2_memory_cost_kib: Argon2id memory cost in KiB. Only used (and defaulted)
          when kdf is "argon2id"; ignored otherwise.
        :param argon2_time_cost: Argon2id iteration count. Only used (and defaulted) when kdf
          is "argon2id"; ignored otherwise.
        :param argon2_parallelism: Argon2id lane count. Only used (and defaulted) when kdf is
          "argon2id"; ignored otherwise.
        :param luggage_id: a stable identity for this Luggage, independent of its file path
          (item 16's rollback anchor: a file path alone isn't a stable identity across sync/
          rename/multi-machine use). None for every Luggage predating this field, and for
          every format_version 1 Luggage (the rollback anchor is v2-only) - assigned once,
          automatically, by create_new (format_version >= 2) and by change_passphrase/
          upgrade_format (which also preserve an existing one across a re-key). If not None,
          must look like uuid.uuid4().hex - see luggage_id_pattern.
        :raises InvalidLuggageParamsError: if any parameter is missing, malformed, or out of
          the accepted range.
        """
        self.master_key_salt = secrets.token_bytes(self.default_salt_legth_bytes) if master_key_salt is None else master_key_salt
        if not isinstance(self.master_key_salt, (bytes, bytearray)):
            raise InvalidLuggageParamsError(
                f"master_key_salt must be bytes, got {type(self.master_key_salt).__name__}")
        if not (self.min_salt_length_bytes <= len(self.master_key_salt) <= self.max_salt_length_bytes):
            raise InvalidLuggageParamsError(
                f"master_key_salt must be between {self.min_salt_length_bytes} and "
                f"{self.max_salt_length_bytes} bytes long, got {len(self.master_key_salt)}")

        if not isinstance(master_key_iterations, int) or isinstance(master_key_iterations, bool):
            raise InvalidLuggageParamsError(
                f"master_key_iterations must be an int, got {type(master_key_iterations).__name__}")
        if not (self.min_iterations <= master_key_iterations <= self.max_iterations):
            raise InvalidLuggageParamsError(
                f"master_key_iterations must be between {self.min_iterations} and "
                f"{self.max_iterations}, got {master_key_iterations}")
        self.master_key_iterations = master_key_iterations

        if format_version is None:
            format_version = self.current_format_version
        if not isinstance(format_version, int) or isinstance(format_version, bool):
            raise InvalidLuggageParamsError(
                f"format_version must be an int, got {type(format_version).__name__}")
        if format_version not in self.supported_format_versions:
            raise InvalidLuggageParamsError(
                f"Unsupported format_version {format_version!r}. This version of cryptoluggage "
                f"supports: {self.supported_format_versions}. Upgrade cryptoluggage to open "
                f"this Luggage.")
        self.format_version = format_version

        if kdf is None:
            kdf = self.default_kdf
        if kdf not in self.supported_kdfs:
            raise InvalidLuggageParamsError(
                f"Unsupported kdf {kdf!r}. This version of cryptoluggage supports: "
                f"{self.supported_kdfs}. Upgrade cryptoluggage to open this Luggage.")
        self.kdf = kdf

        if self.kdf == "argon2id":
            if argon2_memory_cost_kib is None:
                argon2_memory_cost_kib = self.default_argon2_memory_cost_kib
            if argon2_time_cost is None:
                argon2_time_cost = self.default_argon2_time_cost
            if argon2_parallelism is None:
                argon2_parallelism = self.default_argon2_parallelism
            for name, value, lo, hi in (
                    ("argon2_memory_cost_kib", argon2_memory_cost_kib,
                     self.min_argon2_memory_cost_kib, self.max_argon2_memory_cost_kib),
                    ("argon2_time_cost", argon2_time_cost,
                     self.min_argon2_time_cost, self.max_argon2_time_cost),
                    ("argon2_parallelism", argon2_parallelism,
                     self.min_argon2_parallelism, self.max_argon2_parallelism)):
                if not isinstance(value, int) or isinstance(value, bool):
                    raise InvalidLuggageParamsError(f"{name} must be an int, got {type(value).__name__}")
                if not (lo <= value <= hi):
                    raise InvalidLuggageParamsError(f"{name} must be between {lo} and {hi}, got {value}")
            self.argon2_memory_cost_kib = argon2_memory_cost_kib
            self.argon2_time_cost = argon2_time_cost
            self.argon2_parallelism = argon2_parallelism
        else:
            self.argon2_memory_cost_kib = None
            self.argon2_time_cost = None
            self.argon2_parallelism = None

        if luggage_id is not None and not self.luggage_id_pattern.match(luggage_id):
            raise InvalidLuggageParamsError(
                f"luggage_id must be a 32-character lowercase hex string (uuid4().hex), "
                f"got {luggage_id!r}.")
        self.luggage_id = luggage_id

        if envelope_version is not None:
            if not isinstance(envelope_version, int) or isinstance(envelope_version, bool):
                raise InvalidLuggageParamsError(
                    f"envelope_version must be an int, got {type(envelope_version).__name__}")
            if envelope_version not in self.supported_envelope_versions:
                raise InvalidLuggageParamsError(
                    f"Unsupported envelope_version {envelope_version!r}. This version of "
                    f"cryptoluggage supports: {self.supported_envelope_versions}. Upgrade "
                    f"cryptoluggage to open this Luggage.")
        self.envelope_version = envelope_version

    def dumps(self) -> str:
        """Return a serialized, plain-text version of the parameters.
        """
        params_dict = {
            # Convert the byte string (salt) to a Base64-encoded text string
            "master_key_salt": base64.b64encode(self.master_key_salt).decode("utf-8"),
            "master_key_iterations": self.master_key_iterations,
            "format_version": self.format_version,
            "kdf": self.kdf,
        }
        if self.kdf == "argon2id":
            params_dict.update({
                "argon2_memory_cost_kib": self.argon2_memory_cost_kib,
                "argon2_time_cost": self.argon2_time_cost,
                "argon2_parallelism": self.argon2_parallelism,
            })
        if self.luggage_id is not None:
            params_dict["luggage_id"] = self.luggage_id
        # Absent (never written as null) when there is no envelope, so a non-envelope
        # Luggage's params row stays byte-for-byte what it has always been.
        if self.envelope_version is not None:
            params_dict["envelope_version"] = self.envelope_version
        return json.dumps(params_dict).encode("utf-8")

    @staticmethod
    def loads(s: str, legacy: bool = False) -> "LuggageParams":
        """Return a LuggageParams instance from a serialized output produced by dumps().
        :param s: serialized parameter string as stored in the Luggage database.
        :param legacy: if True, the string is unpickled instead of json-decoded (unsafe for tampered
            Luggages, but required for Luggages created with cryptoluggage < 3.1.0)."""

        if not legacy:
            try:
                param_dict = json.loads(s)
                # argon2_* fields are only ever absent legitimately when kdf is not
                # "argon2id" (every file predating the field, or any pbkdf2 file). If kdf IS
                # "argon2id", dumps() always wrote them explicitly, so a missing one here means
                # corruption/tampering, not an old file - require them (KeyError -> the
                # InvalidLuggageParamsError below) rather than silently substituting a default
                # that would derive the wrong key and surface as a confusing "wrong password"
                # failure instead of a clear "corrupted params" one.
                if param_dict.get("kdf") == "argon2id":
                    try:
                        argon2_kwargs = dict(
                            argon2_memory_cost_kib=param_dict["argon2_memory_cost_kib"],
                            argon2_time_cost=param_dict["argon2_time_cost"],
                            argon2_parallelism=param_dict["argon2_parallelism"])
                    except KeyError as ex:
                        raise InvalidLuggageParamsError(
                            f"Luggage parameters declare kdf='argon2id' but are missing "
                            f"{ex}. The Luggage may be corrupted or tampered with.") from ex
                else:
                    argon2_kwargs = dict(
                        argon2_memory_cost_kib=param_dict.get("argon2_memory_cost_kib"),
                        argon2_time_cost=param_dict.get("argon2_time_cost"),
                        argon2_parallelism=param_dict.get("argon2_parallelism"))
                params = LuggageParams(
                    master_key_salt=base64.b64decode(param_dict["master_key_salt"]),
                    master_key_iterations=param_dict["master_key_iterations"],
                    # Absent on every file predating these fields: ALWAYS means format_version
                    # 1 / kdf "pbkdf2" - a structural, permanent fact about what an old file
                    # actually is on disk, not "whatever's currently strongest". Explicit
                    # fallbacks here (not None) are load-bearing: None would instead resolve
                    # through LuggageParams.__init__ to current_format_version/default_kdf,
                    # which are a MOVING TARGET across releases (see their own docstrings) -
                    # letting that leak into how an old file's absent field is interpreted
                    # would silently reinterpret it as a newer format/KDF it was never written
                    # with, breaking decryption (wrong AAD / wrong derived key) the next time
                    # current_format_version or default_kdf changes, exactly the kind of
                    # regression the "every file that opens today keeps opening forever"
                    # guarantee (ROADMAP.md) exists to prevent.
                    format_version=param_dict.get("format_version", 1),
                    kdf=param_dict.get("kdf", "pbkdf2"),
                    luggage_id=param_dict.get("luggage_id"),
                    # Absent on every Luggage predating the envelope, and on every one created
                    # without it: always means "no envelope", the same permanent structural
                    # fact as an absent format_version/kdf (see the note above), never
                    # "whatever this version would default a new Luggage to".
                    envelope_version=param_dict.get("envelope_version"),
                    **argon2_kwargs,
                )
            except InvalidLuggageParamsError:
                raise
            except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError,
                     binascii.Error) as ex:
                raise InvalidLuggageParamsError(
                    "Could not decode the Luggage parameters. If you are opening a Luggage "
                    "created with cryptoluggage < 3.1.0, and you are ENTIRELY SURE the Luggage "
                    "file has not been tampered with, run again with the --legacy option."
                ) from ex
        else:
            try:
                legacy_obj = restricted_loads(s)
            except (pickle.UnpicklingError, EOFError, AttributeError, ValueError) as ex:
                raise InvalidLuggageParamsError(
                    "Could not restricted-unpickle the legacy Luggage parameters.") from ex
            if not isinstance(legacy_obj, LuggageParams):
                raise InvalidLuggageParamsError(
                    f"Legacy params blob did not contain a LuggageParams object "
                    f"(got {type(legacy_obj).__name__}).")
            # Re-run through the constructor (rather than trusting the unpickled __dict__
            # as-is) so the same salt/iteration validation as the JSON path applies here too.
            # format_version/kdf explicit (not None) for the same reason as the JSON path
            # above: a pre-3.1.0 pickled params blob predates both fields entirely, and
            # always means format_version 1 / kdf "pbkdf2" - never "whatever's currently
            # strongest".
            params = LuggageParams(
                master_key_salt=legacy_obj.master_key_salt,
                master_key_iterations=legacy_obj.master_key_iterations,
                format_version=1, kdf="pbkdf2")

        return params

    @classmethod
    def benchmark_argon2id_seconds(cls) -> float:
        """Time how long deriving a key with THIS class's current strongest Argon2id settings
        (default_argon2_memory_cost_kib/time_cost/parallelism - the ones create_new/
        upgrade_format/change_passphrase resolve to by default) takes on this machine, right
        now. A real, concrete number for a human deciding whether to accept an upgrade
        recommendation (see cl open's "not fully upgraded" notice), rather than an abstract
        "this may be slow" warning - particularly useful on a memory-constrained device where
        the default 2 GiB memory cost might be a lot more than a few seconds.

        Uses a throwaway random salt and password - Argon2id's timing does not depend on
        their content, and no real secret is ever touched, so this is safe to call at any
        time, including before ever opening a real Luggage.
        """
        params = cls(kdf="argon2id")
        t0 = time.monotonic()
        _derive_master_key_bytes(secrets.token_bytes(16), params, 32)
        return time.monotonic() - t0


# --- Local, per-machine state (rollback detector + signing nonces) ---------------------------
#
# Local (NOT roaming/synced) per-user state directory: a roamed/synced file here could itself
# be rolled back by the same class of attacker (one with write access to synced storage but
# not the passphrase) the rollback detector below defends against.

def _local_state_dir() -> str:
    """Honors CRYPTOLUGGAGE_ANCHOR_DIR when set, so tests (and anyone who deliberately wants a
    non-default location) don't read/write the real per-user state directory."""
    path = os.environ.get("CRYPTOLUGGAGE_ANCHOR_DIR") or platformdirs.user_state_dir(
        "cryptoluggage", appauthor=False, roaming=False)
    os.makedirs(path, exist_ok=True)
    return path


def _write_local_state_atomic(path: str, data: dict) -> None:
    """Write data to path as 0o600 JSON, atomically (write to a sibling temp file, then
    os.replace) so a crash/interrupt mid-write can never leave a torn/corrupted file behind -
    it is always either the previous valid content or the new valid content. sort_keys=True
    throughout this module's local-state files purely for human readability when someone
    inspects them directly - never load-bearing for anything cryptographic (canonical bytes
    for signing/verification are always re-derived independently, see _rollback_detector_info/
    _canonical_record_bytes)."""
    tmp_path = f"{path}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.remove(tmp_path)
        except FileNotFoundError:
            pass
        raise


# --- General-purpose signing primitive ------------------------------------------------------
#
# A stateless primitive: authenticate arbitrary caller-supplied bytes using a key derived
# from the master secret, optionally chained to a previous signature record's hash so a
# caller-managed sequence of signatures is tamper-evident and order-preserving. Symmetric (a
# keyed MAC via AES-256-GCM, reusing LuggageAEAD rather than adding a separate HMAC code path)
# - not a non-repudiable signature: verifying a record requires the same master secret that
# produced it. The caller owns tracking/storing signature records (chaining is stateless from
# this Luggage's point of view) - but for format_version >= 2 Luggages (which have a
# luggage_id, item 16), this DOES persist a small amount of local, per-device nonce-safety
# state (device id + operation counter - see _next_local_signing_nonce) so the shipped AEAD
# nonce never repeats even across a very large number of signatures. format_version 1 (no
# luggage_id to key that local state by) keeps the original random-nonce construction,
# unchanged. Used directly by callers (`cl sign`/`cl verify-signature`) AND internally by the
# rollback detector below (a single always-fresh, never-chained record - see there for why).

_SIGNATURE_VERSION = "cryptoluggage-signature-v1"
_SIGNATURE_KEY_INFO = b"cryptoluggage-signature-v1"
# Fixed "previous record" value for the first signature in a chain (there is no real
# previous record to hash yet) - analogous to git's root commit having no parent.
_SIGNATURE_GENESIS_HASH = hashlib.sha256(b"cryptoluggage-signature-genesis").digest()


def _signing_state_path_for(luggage_id: str) -> str:
    return os.path.join(_local_state_dir(), f"signing-state-{luggage_id}.json")


# --- Rollback detector (item 16, format_version >= 2 only) ------------------------------------
#
# Even format_version 2's authenticated manifest only proves internal consistency: it cannot
# detect the WHOLE .lug file being replaced with an older, complete, validly-encrypted backup
# (that backup was genuinely valid when it was made - just stale). The rollback detector is a
# small, local, best-effort mitigation for that specific gap: sign a small "cl info"-shaped
# snapshot of this Luggage's own state (via the general-purpose primitive above), including
# the manifest generation, and compare the recorded generation against the current one on
# every open.
#
# A single record, kept only as the latest - not a growing chain. An earlier design chained
# records together (prev_record_hash linking each one to its predecessor), but nothing ever
# re-verified more than the last link anyway (only entries[-1]/entries[-2] were ever read
# back), so the chain wasn't buying any tamper-evidence a single fresh record doesn't already
# give: this Luggage's signing primitive is a symmetric MAC ("anyone who can verify can
# forge" - see its own docstring), so chaining adds nothing against an attacker who has the
# passphrase, and a single record's own tag already fully detects tampering by anyone who
# doesn't.
#
# Deliberately permissive about a MISSING or unverifiable record (this machine has never
# opened this Luggage before, local state was cleared, or the passphrase changed since - all
# ordinary, human-explainable situations): none of those raise anything - there is simply
# nothing reliable to compare against yet, so a fresh record is written and this becomes the
# new locally-trusted baseline. The ONLY thing that raises PossibleRollbackDetected is a
# record that VERIFIES successfully and reports a HIGHER generation than what's here now - a
# real, clumsy rollback signal.

def _rollback_detector_path_for(luggage_id: str) -> str:
    # luggage_id is validated against LuggageParams.luggage_id_pattern (32 lowercase hex
    # chars) before it can ever reach here, so this is never a path-traversal risk even
    # though luggage_id itself lives in the Luggage's unauthenticated plaintext params.
    return os.path.join(_local_state_dir(), f"rollback-detector-{luggage_id}.json")


def _rollback_detector_info(format_version: int, kdf: str, luggage_id: str, name: str,
                            file_size_bytes: int, generation: int) -> dict:
    """The message signed for the rollback detector's local record - the same shape/fields
    `cl info` reports (readable by a human inspecting the raw local state file directly),
    plus "generation" - the one field `cl info` itself never shows (reading it needs the
    passphrase, which `cl info` deliberately never asks for by default) but the whole reason
    this record exists. Keys typed alphabetically here for readability; the actual ordering
    guarantee that matters is sort_keys=True wherever this becomes signing bytes (see
    _canonical_record_bytes), not remembering to type them in order."""
    return {
        "file_size_bytes": file_size_bytes,
        "format_version": format_version,
        "generation": generation,
        "kdf": kdf,
        "luggage_id": luggage_id,
        "name": name,
    }


def _next_local_signing_nonce(luggage_id: str) -> bytes:
    """Reserve and durably persist the next nonce for THIS local device/installation's
    signing operations under luggage_id, then return it - see ROADMAP.md's nonce-safety
    item. The nonce is device_id (8 random bytes, generated once per local installation and
    persisted forever) || operation_counter (4 bytes, strictly monotonic per device, never
    reset). Two different devices occupy disjoint slices of the 96-bit nonce space by
    construction - neither needs to coordinate with or trust the other, since they can't
    communicate anyway, and the signing key they share is identical (both derived from the
    same master secret).

    Persisted (and durable - fsync'd, via _write_local_state_atomic) *before* this returns, so a
    crash between reserving this value and actually using it to sign only wastes that one
    counter value (a harmless gap), never reuses one on the next attempt.

    Known residual limitation, not solved here (documented, same standard as the rollback
    detector's own limitations): restoring the local machine itself from an OS-level snapshot
    could revert this file to a stale value - a much narrower, rarer scenario than the
    file-level backup/restore case _check_and_update_rollback_detector explicitly patches for
    core content encryption.
    """
    path = _signing_state_path_for(luggage_id)
    device_id = None
    counter = 0
    if os.path.exists(path):
        try:
            with open(path, "r") as f:
                state = json.load(f)
            candidate_device_id = bytes.fromhex(state["device_id"])
            if len(candidate_device_id) == 8:
                device_id = candidate_device_id
                counter = int(state.get("operation_counter", 0))
        except (json.JSONDecodeError, KeyError, ValueError, OSError):
            device_id = None
    if device_id is None:
        device_id = secrets.token_bytes(8)
        counter = 0

    counter += 1
    _write_local_state_atomic(path, {
        "luggage_id": luggage_id,
        "device_id": device_id.hex(),
        "operation_counter": counter,
    })
    return device_id + counter.to_bytes(4, "big")


def _derive_signature_key(raw_master_key: bytes) -> bytes:
    """HKDF-expand a domain-separated signing key from the raw master key, independent of
    whichever cipher format_version uses downstream - its own distinct info string so it can
    never collide with any other purpose's key derived the same way."""
    return HKDF(algorithm=hashes.SHA256(), length=LuggageAEAD.key_length_bytes, salt=None,
                info=_SIGNATURE_KEY_INFO, backend=default_backend()).derive(raw_master_key)


def _canonical_record_bytes(record: dict) -> bytes:
    """Deterministic serialization of a signature record, used only to hash it for
    chaining (_record_hash) - never sent through the AEAD cipher itself."""
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _record_hash(record: dict) -> bytes:
    return hashlib.sha256(_canonical_record_bytes(record)).digest()


def _signature_aad(luggage_id, timestamp: str, prev_record_hash: bytes, message: bytes) -> bytes:
    """Build the AEAD associated data for one signature record. Each variable-length field
    is hashed to a fixed 32 bytes before concatenation - never raw-concatenate
    variable-length strings, which opens a canonicalization-ambiguity hole (e.g.
    HMAC(k,"ab"+"c") colliding with HMAC(k,"a"+"bc") under naive concatenation)."""
    return (hashlib.sha256(_SIGNATURE_KEY_INFO).digest()
            + hashlib.sha256((luggage_id or "").encode("utf-8")).digest()
            + hashlib.sha256(timestamp.encode("utf-8")).digest()
            + prev_record_hash
            + hashlib.sha256(message).digest())


def _tree_to_jsonable(node):
    """Recursively convert a model.Dir/model.File tree into a JSON-serializable
    structure. Used only for format_version >= 2 luggages (v1 keeps pickling
    the tree forever, via RestrictedUnpickler)."""
    if isinstance(node, model.Dir):
        return {"type": "dir", "name": node.name,
                "children": [_tree_to_jsonable(c) for c in node.children.values()]}
    else:
        return {"type": "file", "name": node.name, "token_id": node.token_id}


def _tree_from_jsonable(obj, parent=None):
    """Inverse of _tree_to_jsonable: rebuild a model.Dir/model.File tree (with
    .parent links) from the JSON structure produced by it."""
    try:
        node_type = obj["type"]
    except (TypeError, KeyError) as ex:
        raise ValueError("Corrupted tree JSON: missing 'type' field") from ex
    if node_type == "dir":
        d = model.Dir(name=obj["name"], parent=parent, children=[])
        for child_obj in obj["children"]:
            child = _tree_from_jsonable(child_obj, parent=d)
            d.children[child.name] = child
        return d
    elif node_type == "file":
        return model.File(name=obj["name"], parent=parent, token_id=obj["token_id"])
    else:
        raise ValueError(f"Corrupted tree JSON: unknown node type {node_type!r}")


class SecretsDict(sortedcontainers.SortedDict):
    def __init__(self, luggage, *args, **kwargs):
        # Held as a weakref so this back-reference does not form a reference cycle with the
        # owning Luggage (which would delay Luggage.__del__/close() until the next cyclic GC
        # pass instead of running deterministically via refcounting).
        self._luggage_ref = weakref.ref(luggage)
        super().__init__(*args, **kwargs)

    @property
    def luggage(self):
        luggage = self._luggage_ref()
        if luggage is None:
            raise ReferenceError("The Luggage owning this SecretsDict no longer exists.")
        return luggage

    def __repr__(self):
        # Contents (and even names) are redacted so an uncaught exception, log line, or
        # debugger printing a SecretsDict does not leak plaintext secrets into stderr/logs/
        # shell history - sortedcontainers.SortedDict's own __repr__ would otherwise show
        # every key/value pair verbatim.
        return f"<SecretsDict: {len(self)} secret{'s' if len(self) != 1 else ''}>"

    __str__ = __repr__

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self.write_to_db(commit=True)

    def __delitem__(self, key):
        super().__delitem__(key)
        self.write_to_db(commit=True)

    def write_to_db(self, commit=True):
        cursor = self.luggage.db_conn.cursor()
        cursor.execute(
            "REPLACE INTO token_store (id, token) VALUES (?, ?)",
            (self.luggage.secrets_id, self.luggage.encrypt_row(self.luggage.secrets_id, self.dumps())))
        self.luggage._bump_manifest(cursor)
        if commit:
            self.luggage.db_conn.commit()
            self.luggage._maybe_auto_compact()

    def dumps(self):
        # format_version >= 2 luggages store secrets as JSON instead of pickle (item 9):
        # decrypt_row already authenticates the ciphertext (AES-GCM), but avoiding pickle
        # for the plaintext payload removes a latent deserialization-RCE surface even in
        # the residual case where an attacker has recovered the master key out-of-band
        # (e.g. offline-cracked a weak passphrase) and plants a tampered file back for the
        # legitimate user to reopen. v1 keeps pickling forever, unconditionally.
        if self.luggage.params.format_version >= 2:
            return json.dumps(dict(self)).encode("utf-8")
        return pickle.dumps(dict(self))

    @staticmethod
    def read_from_db(luggage):
        """Read the secrets dict from the luggage's encrypted database.
        Also update luggage._secrets."""
        try:
            cursor = luggage.db_conn.cursor()
        except AttributeError as ex:
            if luggage.db_conn is None:
                raise LuggageClosedError()
            else:
                raise ex

        # Load encrypted secrets
        for secrets_token, in cursor.execute(r"SELECT token FROM token_store"
                                             f" WHERE id={luggage.secrets_id:d}"):
            luggage._secrets = SecretsDict(luggage=luggage)
            decrypted = luggage.decrypt_row(luggage.secrets_id, secrets_token)
            if luggage.params.format_version >= 2:
                try:
                    secrets_dict = json.loads(decrypted.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError) as ex:
                    raise BadPasswordOrCorruptedException(
                        "Could not JSON-decode the secrets dict.") from ex
                if not isinstance(secrets_dict, dict):
                    raise BadPasswordOrCorruptedException("Loaded secrets is not a dict")
            else:
                # Only allow dicts to be loaded
                secrets_dict = restricted_loads(decrypted)
                if not isinstance(secrets_dict, dict):
                    raise pickle.UnpicklingError("Loaded secrets is not a dict")
            luggage._secrets.update(secrets_dict)
            return luggage._secrets
        else:
            raise ValueError(f"Could not find parameter entry "
                             f"id#{luggage.secrets_id}. Corrupted Luggage?")


class EncryptedFS(model.Dir):
    """Provide access to the encrypted filesystem of a Luggage
    """

    def __init__(self, luggage: "Luggage", root: model.Dir = None):
        """
        :param luggage: open luggage
        :param root: root directory for this EncryptedFS
        """
        # Held as a weakref for the same reason as SecretsDict._luggage_ref above.
        self._luggage_ref = weakref.ref(luggage)
        cursor = self.luggage.db_conn.cursor()
        if root is None:
            for root_node_token, in cursor.execute(r"SELECT token FROM token_store"
                                                   f" WHERE id={self.luggage.root_folder_id:d}"):
                decrypted = self.luggage.decrypt_row(self.luggage.root_folder_id, root_node_token)
                if self.luggage.params.format_version >= 2:
                    try:
                        root_obj = _tree_from_jsonable(json.loads(decrypted.decode("utf-8")))
                    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as ex:
                        raise BadPasswordOrCorruptedException(
                            "Could not JSON-decode the encrypted filesystem tree.") from ex
                else:
                    root_obj = restricted_loads(decrypted)
                if not isinstance(root_obj, model.Dir):
                    raise pickle.UnpicklingError("Loaded root is not a Dir")
                self.root = root_obj
                break
            else:
                raise BadPasswordOrCorruptedException(f"Could not find parameter entry id{self.secrets_id}.")
        else:
            self.root = root

    @property
    def luggage(self):
        luggage = self._luggage_ref()
        if luggage is None:
            raise ReferenceError("The Luggage owning this EncryptedFS no longer exists.")
        return luggage

    @property
    def children(self):
        return self.root.children

    @property
    def name(self):
        return self.root.name

    @name.setter
    def name(self, new_value):
        self.root.name = new_value

    @property
    def parent(self):
        return self.root.parent

    @parent.setter
    def parent(self, new_value):
        self.root.parent = new_value

    def insert_disk_file(self, virtual_path, file_or_path, cursor=None):
        """Insert a file from disk into the luggage's encrypted filesystem.

        :param virtual_path: a str-like object that points to a file in the Luggage's
          virtual (encrypted) filesystem or an existing dir. Example paths are:
                /a.txt
                a.txt
          A file named a.txt at the luggage's root.
                /a/b/c.bin
                a/b/c.bin
          file named c.bin under b; b is a subdir of a;
          a is a subdir of the luggage's root.
        :param value: a str-like object with the input file's path, or an open file-like
            object that can be read()
        :param cursor: if None, a cursor is created from the current connection
          to the db, and changes are commited after insertion. If not None,
          this cursor is used and changes are NOT commited.
        """
        target_dir, target_name = self.get_target_dir_and_name(
            target_path=virtual_path, source_file_or_path=file_or_path)

        # Delete previous file if existing
        if target_name in target_dir.children:
            raise OverwriteRefuseError(
                target_name,
                os.path.join(target_dir.path, target_name))

        # Get file contents
        try:
            with open(file_or_path, "rb") as f:
                contents = f.read()
        except (TypeError, FileNotFoundError):
            try:
                contents = file_or_path.read()
            except AttributeError:
                if os.path.islink(file_or_path) and not os.path.exists(file_or_path):
                    print(f"Warning: found broken link {file_or_path!r} "
                          f"-> {os.path.realpath(file_or_path)!r}. Skipping.")
                    return
                else:
                    raise ValueError(f"right value of type {type(file_or_path)} not valid")
        except PermissionError:
            raise BadPathException(f"The target path {file_or_path!r} cannot be read due to permission errors.")
        assert contents is not None

        # Store new token. The row id is needed before encryption (it is part of the AAD for
        # format_version >= 2, see Luggage.encrypt_row), so insert a placeholder first to
        # claim the id, then overwrite it with the real encrypted token.
        file_cursor = self.luggage.db_conn.cursor() if cursor is None else cursor
        file_cursor.execute(r"INSERT INTO token_store (token) VALUES (?)", (b"",))
        new_token_id = file_cursor.lastrowid
        file_cursor.execute(r"UPDATE token_store SET token=? WHERE id=?",
                            (self.luggage.encrypt_row(new_token_id, contents), new_token_id))
        new_file = model.File(name=target_name, parent=target_dir, token_id=new_token_id)
        target_dir.children[new_file.name] = new_file
        self._replace_root_dumps(cursor=file_cursor, commit=cursor is None)

    def get_target_dir_and_name(self, target_path, source_file_or_path, create=True):
        """
        Given a target virtual path and a path or file-like objects,
        verify that they are valid (raises BadPathException otherwise),
        and return the :class:`model.Dir` where a file can be stored,
        and the name that file should have (target_path can point to a directory,
        and in that case source_file_or_path must be a path (otherwise a BadPathException is rised).
        :param target_path: a path within the luggage. It can point to existing files (its dir and name are returned),
          or to existing dirs. If it points to a dir, it is verified that that dir does not have a subfolder
          with the same name as source_file_or_path. If verification passes, the dir pointed at becomes
          the one being returned.
        :param source_file_or_path: a path to a disk file (existence not checked), or an open file-like object.
          If an open file is passed as argument, target path must point to a file or a BadPathException is risen.
        :param create: if True, parent folder are created as needed
        :return: target_dir, target_name; where target_dir is a :class:`model.Dir` instance
          and target_name is the name that should be used for the contents of insert source_file_or_path
        """
        # Initially assume that target_path points to a file in the luggage   
        virtual_parent_names, target_name = self.split_path(target_path)

        # If the target_path is the root, the target_dir and name are trivial
        if not target_name:
            return self.root, os.path.basename(source_file_or_path)

        # Initially set target dir to the parent of target_path (creating if necessary)
        target_dir = self.dir_from_parents(parent_names=virtual_parent_names, create=create)

        # If the target_path is an existing dir, set that to the target_dir but make the target_name 
        # The name of the source file or path
        try:
            if target_name in target_dir.children:
                target_dir = target_dir.children[target_name]
                target_name = os.path.basename(source_file_or_path)
        except AttributeError:
            # It is not a dir, no modification is needed
            raise OverwriteRefuseError(target_dir.name, target_dir.path)

        # Ensure the destination is a dir
        try:
            _ = target_dir.children
        except AttributeError:
            raise OverwriteRefuseError(target_dir.name, target_dir.path)

        return target_dir, target_name

    def insert_disk_dir(self, virtual_path, dir_path):
        """Recursively insert an external directory into the luggage.
        """
        dir_path = os.path.abspath(dir_path)
        # os.walk(followlinks=True) does not itself guard against a directory symlink cycle
        # (e.g. a/link -> a), which would otherwise make this recurse forever. Track which
        # real (symlink-resolved) directories have already been visited and prune any
        # subdirectory that would revisit one.
        seen_real_dirs = {os.path.realpath(dir_path)}

        for dirpath, dirnames, filenames in os.walk(dir_path, followlinks=True):
            pruned_dirnames = []
            for name in dirnames:
                real_subdir = os.path.realpath(os.path.join(dirpath, name))
                if real_subdir in seen_real_dirs:
                    continue
                seen_real_dirs.add(real_subdir)
                pruned_dirnames.append(name)
            dirnames[:] = pruned_dirnames

            dirpath = os.path.abspath(dirpath)
            target_dir_path = os.path.join(
                os.sep, virtual_path,
                dirpath.replace(os.path.dirname(os.path.abspath(dir_path)) + os.sep, ""))

            for file_name in filenames:
                target_file_path = os.path.join(target_dir_path, file_name)
                self.insert_disk_file(
                    virtual_path=target_file_path,
                    file_or_path=os.path.join(dirpath, file_name))
            if not filenames:
                # Make sure that dirs without files are also created
                _ = self.dir_from_path(virtual_path=target_dir_path, create=True)
        self._replace_root_dumps(cursor=self.luggage.db_conn.cursor(), commit=True)

    def export(self, virtual_path, output_path, overwrite=False):
        """Export virtual_path (a file or directory) into output_path on disk.
        :param overwrite: if False (the default), refuse to overwrite any existing plaintext
          file this export would write to. Written files are created with mode 0o600.
        """
        output_path = os.path.realpath(os.path.expanduser(output_path))
        while virtual_path and virtual_path[0] == os.sep:
            virtual_path = virtual_path[1:]
        print(f"Exporting {virtual_path or '/'} into {output_path}...")
        try:
            contents = self[virtual_path]
            if hasattr(contents, "children"):
                # Export a dir
                if os.path.isfile(output_path):
                    raise ValueError(f"Cannot export directory {virtual_path} to existing file {output_path}")
                else:
                    output_path = os.path.join(output_path, os.path.basename(virtual_path))
                    os.makedirs(output_path, exist_ok=True)

                os.makedirs(output_path, exist_ok=True)
                remaining_elements = list(contents.children.values())
                while remaining_elements:
                    current_element = remaining_elements.pop()
                    current_path = current_element.path.replace(virtual_path, "")
                    while current_path and current_path[0] == os.sep:
                        current_path = current_path[1:]
                    try:
                        for child in current_element.children.values():
                            remaining_elements.append(child)
                        target = os.path.join(output_path, current_path)
                        os.makedirs(target, exist_ok=True)
                    except AttributeError:
                        target = os.path.join(output_path, current_path)
                        os.makedirs(os.path.dirname(target), exist_ok=True)
                        _write_new_plaintext_file(target, self[current_element.path], overwrite=overwrite)
            else:
                # Export a file
                if not os.path.exists(output_path) or os.path.isfile(output_path):
                    os.makedirs(os.path.dirname(output_path), exist_ok=True)
                    _write_new_plaintext_file(output_path, contents, overwrite=overwrite)
                elif os.path.isdir(output_path):
                    target = os.path.join(output_path, os.path.basename(virtual_path))
                    _write_new_plaintext_file(target, contents, overwrite=overwrite)
                else:
                    raise RuntimeError(f"Unexpected situation {virtual_path} -> {output_path}")

        except KeyError:
            raise BadPathException(f"Virtual path {virtual_path} does not exist.")

    def move(self, source_path, target_path):
        """Move source into target, creating target's parents recursively if necessary.
        source_path must exist prior to this call. Target path will be overwritten if both source and target
        are files. If target_path is an existing dir, source is simply moved into it.
        """
        source_node = self.get_node(virtual_path=source_path)
        try:
            target_node = self.get_node(virtual_path=target_path)

            # Refuse to overwrite existing files and into its own subdirs
            try:
                _ = target_node.children
                if any(child == source_node.name for child in target_node.children):
                    raise OverwriteRefuseError(source_path, os.path.join(target_path, source_node.name))
                current_node = target_node
                while current_node.parent is not None:
                    if current_node.parent is source_node:
                        raise BadPathException(f"Cannot move {source_path!r} into its own subdirectory {target_path!r}")
                    current_node = current_node.parent
            except AttributeError:
                raise OverwriteRefuseError(source_path, target_path)

            if source_node is target_node:
                raise BadPathException(f"Cannot move {source_path} to itself")
            # Moving to an existing path
            try:
                # Moving into an existing dir
                if source_node.name in target_node.children:
                    if hasattr(target_node.children[source_node.name], "children"):
                        raise BadPathException(
                            f"Cannot move directory {source_path} into existing file {target_node.children[source_name]}")
                # source_node.parent.children[source_node.name]
                del source_node.parent.children[source_node.name]
                source_node.parent = target_node
                source_node.parent.children[source_node.name] = source_node
            except AttributeError:
                # Moving into an existing file
                if hasattr(source_node, "children"):
                    raise BadPathException(
                        f"Cannot move directory {source_path} into existing file {target_path}")
                del self[target_node.path]
                del source_node.parent.children[source_node.name]
                source_node.name = target_node.name
                source_node.parent = target_node.parent
                source_node.parent.children[source_node.name] = source_node
        except KeyError:
            # Moving into a new path;
            target_parents, target_name = self.split_path(virtual_path=target_path)
            target_node = self.dir_from_parents(parent_names=target_parents, create=True)
            del source_node.parent.children[source_node.name]
            target_name = target_name if target_name else source_node.name
            source_node.parent = target_node
            source_node.name = target_name
            source_node.parent.children[source_node.name] = source_node

        self._replace_root_dumps(cursor=self.luggage.db_conn.cursor(), commit=True)

    def get_node(self, virtual_path, load_contents=False):
        """Get the model.Node corresponding to a path, or raise KeyError if not found.
        (Note that both Files and Dirs can be returned).

        :param load_contents: if virtual_path exists and is a file, its contents
          are returned instead of the file node if load_contents is True
        """
        parent_names, file_name = self.split_path(virtual_path)
        if not parent_names and not file_name:
            return self

        target_dir = self.dir_from_parents(parent_names=parent_names, create=False)

        target_element = target_dir.children[file_name]
        try:
            target_element.children
        except AttributeError:
            if load_contents:
                cursor = self.luggage.db_conn.cursor()
                for token_data, in cursor.execute("SELECT token FROM token_store "
                                                  f"WHERE id={target_element.token_id:d}"):
                    return self.luggage.decrypt_row(target_element.token_id, token_data)

        return target_element

    def dumps(self):
        """Return a serialized string that represents the root node of this encrypted
        filesystem. It does not contain encrypted data, only the filesystem structure
        and pointers to the token database. format_version >= 2 luggages use JSON
        (item 9); v1 keeps pickling forever, unconditionally.
        """
        if self.luggage.params.format_version >= 2:
            return json.dumps(_tree_to_jsonable(self.root)).encode("utf-8")
        return pickle.dumps(self.root)

    def split_path(self, virtual_path):
        """Split a virtual path into a list of parent names (first one, if present,
        is a subdirectory of the root), and file_name.
        No checks are made about number of parents of file_name contents
        :return: parent_name_list, file_name
        """
        # if any(c not in string.printable for c in virtual_path):
        #     raise ValueError(f"Virtual path '{virtual_path}' contains non-printable characters")
        parents, file_name = os.path.split(virtual_path)
        parent_names = []
        while parents and os.path.normpath(parents) != "/":
            parents, parent_name = os.path.split(os.path.normpath(parents))
            parent_names.append(parent_name)
        if not file_name and parent_names:
            file_name = parent_names[0]
            parent_names = parent_names[1:]

        return list(reversed(parent_names)), file_name

    def dir_from_path(self, virtual_path, create=True):
        """Get a directory corresponding to virtual_path. Note that the last
        element of virtual_path is assumed to be the name of the deepest
        directory.

        :param create: if True, parent directories are created as needed. Otherwise,
          a KeyError is raised.
        """
        parent_names, file_name = self.split_path(virtual_path=virtual_path)
        parent_names.append(file_name)
        return self.dir_from_parents(parent_names=parent_names, create=create)

    def dir_from_parents(self, parent_names, create=True):
        """Return the model.Dir instance pointed by a list of parent names,
        i.e., its path.

        :param create: if True, parent dirs are created as necessary.
          Otherwise, if any element before the last one does not exist
          in the luggage, a KeyError exception in raised.
        """
        target_dir = self.root
        for name in parent_names:
            try:
                target_dir = target_dir.children[name]
            except KeyError as ex:
                if create:
                    # Parent dir did not exist - create it
                    new_dir = model.Dir(name=name, parent=target_dir)
                    target_dir.children[name] = new_dir
                    target_dir = new_dir
                else:
                    raise ex
            if not hasattr(target_dir, "children"):
                raise BadPathException(f"{target_dir} is not a directory")
        return target_dir

    def print_node_list(self, filter_string=None):
        """Print a list of all nodes contained in the filesystem"""
        nodes = self.root.get_descendents(get_files=True, get_dirs=True)

        try:
            # Get and show the root
            _ = next(nodes)
            print(f"[{self.luggage.path}]")
        except StopIteration:
            raise RuntimeError(f"Error getting the root of the encrypted filesystem of {self.luggage.path}. "
                               f"Something is very wrong )-:")

        match_found = False
        for node in nodes:
            if filter_string is None or fnmatch.fnmatch(node.path.lower(), f"*{filter_string.lower()}*"):
                match_found = True
                print(node.path + ("" if not hasattr(node, "children") else "/"))
        if not match_found and filter_string is not None:
            print(f"No secret file found matching filter '{filter_string}'.")

    def print_tree(self, filter_string=None):
        """Print the filesystem hierarchy as a tree
        """
        self._print_node(node=self.root, level=0, filter_string=filter_string)

    def _print_node(self, node, level, filter_string=None):
        s = " " * (3 * (level - 1)) + (" +-" if level > 0 else "")

        relevant_subfolder = hasattr(node, "children") and \
                             (filter_string is None
                              or any(filter_string in d.name for d in node.get_all_descendents()))

        if node is not self.root or self.luggage.encrypted_fs.root is not self.root:
            if filter_string is None or filter_string.lower() in node.path.lower() or relevant_subfolder:
                if hasattr(node, "children"):
                    lbracket, rbracket = "[", "/]"
                else:
                    lbracket, rbracket = "--", " "
                print(s + f"{lbracket}{node.name}{rbracket}")
        else:
            print(f"[{self.luggage.path}]")
        try:
            if relevant_subfolder:
                for name, node in node.children.items():
                    # print(" " * (3 * (level)) + " |")
                    self._print_node(node=node, level=level + 1,
                                     filter_string=filter_string if filter_string != name else None)
        except AttributeError:
            pass

    def _replace_root_dumps(self, cursor, commit=False):
        cursor.execute(r"REPLACE INTO token_store (id, token) VALUES (?, ?)",
                       (self.luggage.root_folder_id,
                        self.luggage.encrypt_row(
                            self.luggage.root_folder_id, self.luggage.encrypted_fs.dumps())))
        self.luggage._bump_manifest(cursor)
        if commit:
            self.luggage.db_conn.commit()
            self.luggage._maybe_auto_compact()

    def __getitem__(self, virtual_path):
        """Return an EncryptedFS instance if a dir is pointed to,
        or the contents of a file if a file is pointed to.
        :param virtual_path: path to the element to be retrieved
        :return: if virtual_path points to a folder, an EncryptedFS instance
          is returned. If it points to a file, the contents (bytes) of the
          file are returned.
        """
        node = self.get_node(virtual_path=virtual_path, load_contents=True)
        if isinstance(node, model.Dir):
            return EncryptedFS(luggage=self.luggage, root=node)
        return node

    def __setitem__(self, virtual_path, value):
        """Save a file or directory to the virtual path, creating parent dirs as necessary.
        Virtual path splitting is based on os.path. Virtual paths may optionally include a leading os.sep.
        If a directory is inserted, its contents are inserted recursively.

        :param virtual_path: a str-like object that points to a file in the Luggage's
          virtual (encrypted) filesystem. Example paths are:
                /a.txt
                a.txt
          A file named a.txt at the luggage's root.
                /a/b/c.bin
                a/b/c.bin
          file named c.bin under b; b is a subdir of a;
          a is a subdir of the luggage's root.
        :param value: either:
          - a str-like object pointing to a directory
          - a str-like object pointing to a file path
          - an open file-like object that can be read()
        """
        if hasattr(value, "read") or os.path.isfile(value):
            self.insert_disk_file(virtual_path=virtual_path, file_or_path=value)
        elif os.path.isdir(value):
            self.insert_disk_dir(virtual_path=virtual_path, dir_path=value)
        elif not os.path.exists(value):
            raise BadPathException(f"Path {value!r} does not exist on disk")
        else:
            raise ValueError(f"Invalid assignment ({value}). Must be an existing file, filepath or dirpath")

    def __delitem__(self, key):
        """Delete a file or a dir, recursively in the latter case
        """
        parent_names, name = self.split_path(key)
        target_dir = self.dir_from_parents(parent_names=parent_names, create=False)
        if not name:
            if target_dir is self.luggage.encrypted_fs.root:
                raise BadPathException("Cannot delete_node the root")
            target = target_dir
        else:
            target = target_dir.children[name]
        cursor = self.luggage.db_conn.cursor()
        try:
            # Assume it is a file
            cursor.execute(f"DELETE FROM token_store WHERE id={target.token_id:d}")
        except AttributeError:
            # It must be a directory
            for file in target.get_descendents(get_files=True, get_dirs=False):
                cursor.execute(f"DELETE FROM token_store WHERE id={file.token_id:d}")

        del target.parent.children[target.name]
        self._replace_root_dumps(cursor, commit=True)

    def __contains__(self, virtual_path):
        """
        :return: True if and only if virtual_path points to an existing element
        in the encrypted filesystem
        """
        parent_names, name = self.split_path(virtual_path)
        try:
            target_dir = self.dir_from_parents(parent_names=parent_names, create=False)
            return not name or name in target_dir.children
        except KeyError:
            return False

    def __iter__(self):
        return self.root.__iter__()

    def __repr__(self):
        return f"{self.__class__.__name__}({repr(self.root)})"


class Luggage:
    """Luggage (encrypted database for secrets and files).
    """
    # Negative IDs are reserved for special entries. Non-negative IDs are for secret file contents.
    root_folder_id, secrets_id, params_id = range(-3, 0)
    # format_version >= 2 only: the authenticated manifest row (see LuggageAEAD, _read_manifest).
    manifest_id = -4
    # Envelope Luggages only (see KeyslotFactor): the keyslot row - a JSON array, one object
    # per enrolled keyslot. Its STRUCTURE is plaintext by necessity (the master key is not
    # known yet when an unlock attempt starts), but every field that carries meaning is
    # independently encrypted inside it: "wrapped_key" under that slot's own KEK, "label"
    # under the master key. Its integrity is covered by the manifest (format_version >= 2) via
    # keyslots_digest - see _verify_manifest_matches_disk.
    keyslots_id = -5
    # Upper bound on the keyslot row's size, checked BEFORE it is parsed as JSON: a corrupted
    # or maliciously oversized row must fail cheaply instead of being handed to a parser.
    # Orders of magnitude above any realistic row (a slot is a few hundred bytes).
    max_keyslots_row_bytes = 1024 * 1024

    # Automatic compaction thresholds (see compact/_maybe_auto_compact, and ROADMAP.md's
    # "Database compaction" item). Both conditions must hold - AND, not OR: the generation
    # count is a cooldown gating how often a real, whole-file-rewriting compaction can even be
    # attempted, and the reclaimable fraction decides whether it is actually worth doing once
    # that cooldown has elapsed.
    compaction_cooldown_generations = 25
    compaction_min_reclaimable_fraction = 0.10

    @staticmethod
    def _role_for_id(token_id: int) -> str:
        """Return the AAD role string for token_id (format_version >= 2 only)."""
        if token_id == Luggage.secrets_id:
            return "secrets"
        if token_id == Luggage.root_folder_id:
            return "root"
        if token_id == Luggage.manifest_id:
            return "manifest"
        if token_id >= 0:
            return "file"
        raise ValueError(f"Unknown role for token id {token_id}")

    @staticmethod
    def _crypto_encrypt(format_version, master_fernet, master_aead, token_id, plaintext: bytes,
                        nonce: bytes = None) -> bytes:
        """Encrypt plaintext for token_id under the given format_version, using whichever of
        master_fernet (format_version 1) / master_aead (format_version >= 2) applies. A
        staticmethod (rather than an instance method) so create_new can use it before a
        Luggage instance exists, and change_passphrase can use it with old/new key material
        that is not (yet, or any longer) the instance's own self.master_fernet/master_aead.

        :param nonce: format_version >= 2 only - an explicit 12-byte nonce (see
          LuggageAEAD.encrypt_binary); None generates a random one. format_version 1 (Fernet)
          does not support an explicit nonce/IV - always None for format_version 1.
        """
        if format_version == 1:
            return master_fernet.encrypt_binary(plaintext)
        aad = LuggageAEAD.make_aad(token_id, Luggage._role_for_id(token_id), format_version)
        return master_aead.encrypt_binary(plaintext, aad=aad, nonce=nonce)

    @staticmethod
    def _crypto_decrypt(format_version, master_fernet, master_aead, token_id, token: bytes) -> bytes:
        """Inverse of _crypto_encrypt."""
        if format_version == 1:
            return master_fernet.decrypt_binary(token)
        aad = LuggageAEAD.make_aad(token_id, Luggage._role_for_id(token_id), format_version)
        return master_aead.decrypt_binary(token, aad=aad)

    def encrypt_row(self, token_id: int, plaintext: bytes, cursor=None) -> bytes:
        """Encrypt plaintext for token_id using this luggage's current format/key material.
        This is the only method SecretsDict/EncryptedFS should use to encrypt a row - it
        picks the right scheme (and, for format_version >= 2, the right AAD and nonce)
        automatically.

        :param cursor: format_version >= 2 only. A cursor on this Luggage's own db_conn,
          reused (not a separate connection) so the nonce-counter reservation below and the
          eventual row write land in the same transaction - pass the cursor already in hand
          at the call site if there is one, or omit it to have one created here. Never pass a
          cursor from a different connection.
        """
        nonce = None
        if self.params.format_version >= 2:
            if cursor is None:
                cursor = self.db_conn.cursor()
            nonce = self._next_nonce_counter(cursor).to_bytes(12, "big")
        return self._crypto_encrypt(
            self.params.format_version, self.master_fernet, self.master_aead, token_id,
            plaintext, nonce=nonce)

    def decrypt_row(self, token_id: int, token: bytes) -> bytes:
        """Inverse of encrypt_row."""
        return self._crypto_decrypt(
            self.params.format_version, self.master_fernet, self.master_aead, token_id, token)

    def _read_manifest(self) -> dict:
        """format_version >= 2 only. Return the authenticated manifest: at minimum
        {"generation": int, "file_ids": [int, ...]}, plus "nonce_counter": int once this
        Luggage has adopted the nonce-safety item (absent on any manifest predating it -
        callers must treat that as 0, nothing reserved yet, never as an error), plus
        "last_compacted_generation": int once this Luggage has been compacted at least once
        (absent on any manifest predating the compaction item, or never yet compacted -
        callers must likewise treat that as 0, i.e. "never compacted", see
        _compaction_is_due), plus whatever else a future field might add.

        Unlike an earlier version of this method (and of _bump_manifest), which each
        reconstructed a fresh dict containing only the fields they explicitly knew about,
        this preserves every key actually present in the decrypted JSON, validating/coercing
        only the ones this code currently understands. Silently dropping an unrecognized key
        at read time would defeat any attempt to preserve it on the next write (see
        _bump_manifest) - the same field would look "absent" again on the very next read,
        indistinguishable from a Luggage that never had it, which is exactly the hazard that
        made an unannounced nonce_counter unsafe to blindly reinitialize to 0.
        """
        cursor = self.db_conn.cursor()
        cursor.execute("SELECT token FROM token_store WHERE id=?", (self.manifest_id,))
        row = cursor.fetchone()
        if row is None:
            raise LuggageIntegrityError(
                "This Luggage's format_version claims manifest support, but no manifest row "
                "is present. The Luggage may be corrupted or tampered with.")
        try:
            manifest = json.loads(self.decrypt_row(self.manifest_id, row[0]))
            if not isinstance(manifest, dict):
                raise ValueError(f"manifest is not a JSON object (got {type(manifest).__name__})")
            manifest["generation"] = int(manifest["generation"])
            manifest["file_ids"] = [int(i) for i in manifest["file_ids"]]
            if "nonce_counter" in manifest:
                manifest["nonce_counter"] = int(manifest["nonce_counter"])
            if "last_compacted_generation" in manifest:
                manifest["last_compacted_generation"] = int(manifest["last_compacted_generation"])
            if "keyslots_digest" in manifest:
                manifest["keyslots_digest"] = str(manifest["keyslots_digest"])
            return manifest
        except BadPasswordOrCorruptedException:
            raise
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as ex:
            raise LuggageIntegrityError(f"Could not parse this Luggage's manifest: {ex}") from ex

    def _write_manifest(self, manifest: dict, cursor) -> None:
        """format_version >= 2 only. Write (but do not commit) the manifest row using cursor.

        Every single encrypt_binary call made under this Luggage's key - content rows via
        _next_nonce_counter below, and the manifest row's own re-encryption right here - draws
        the next value from one shared, monotonically-increasing nonce_counter, never a
        randomly-generated nonce (see ROADMAP.md's nonce-safety item). This method always
        reserves and persists one further value for its OWN encryption on top of whatever the
        caller already reserved for a content row (if any) - so two manifest writes within the
        same higher-level operation (e.g. _next_nonce_counter's own provisional write,
        followed by _bump_manifest's final one) never reuse a nonce even though they target
        the same row id.
        """
        manifest = dict(manifest)
        manifest["nonce_counter"] = manifest.get("nonce_counter", 0) + 1
        # Envelope Luggages: the keyslot row's structure has to be plaintext (the master key
        # isn't known yet when an unlock attempt starts), so it is the manifest that makes it
        # tamper-evident, exactly like file_ids does for every other row. What is recorded is
        # this SESSION'S CACHED digest, updated only when this code itself enrolls or revokes a
        # slot - never a fresh re-read of the row on every write (see _write_keyslots).
        if self.params.envelope_version is not None and self._keyslots_digest is not None:
            manifest["keyslots_digest"] = self._keyslots_digest
        nonce = manifest["nonce_counter"].to_bytes(12, "big")
        aad = LuggageAEAD.make_aad(self.manifest_id, "manifest", self.params.format_version)
        token = self.master_aead.encrypt_binary(
            json.dumps(manifest).encode("utf-8"), aad=aad, nonce=nonce)
        cursor.execute("INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                       (self.manifest_id, token))

    def _next_nonce_counter(self, cursor) -> int:
        """format_version >= 2 only. Atomically reserve the next nonce_counter value for a
        CONTENT row (secrets/root/file - never the manifest row itself, which reserves its
        own via _write_manifest), persisting the reservation into the manifest immediately
        (within the same uncommitted transaction as cursor), then return it for the caller to
        use as that row's nonce. Crash safety: since this write and the eventual content-row
        write both live in the same transaction as everything else in the calling operation
        (which only ever commits as a whole via db_conn.commit()), an interrupted operation
        simply never commits at all - there is no partial state where a reserved value was
        used without also being durably persisted, or vice versa.
        """
        manifest = self._read_manifest()
        next_value = manifest.get("nonce_counter", 0) + 1
        new_manifest = dict(manifest)
        new_manifest["nonce_counter"] = next_value
        self._write_manifest(new_manifest, cursor)
        return next_value

    def _bump_manifest(self, cursor) -> None:
        """format_version >= 2 only. Recompute file_ids from the DB's actual current rows
        (via cursor, same uncommitted transaction) and increment the generation counter,
        preserving any other fields already in the manifest (e.g. nonce_counter) instead of
        rewriting it from scratch - an earlier version of this method reconstructed the
        manifest as exactly {"generation", "file_ids"}, which silently dropped any other
        field on every write; that is a genuine backward-compatibility hazard for any field
        whose safety depends on never appearing to reset to absent (nonce_counter's ever
        having been dropped and reintroduced as absent would look identical to "never
        migrated", and be reinitialized to 0, reusing already-used nonces).
        Call this once, using the same cursor, right before every commit that inserts,
        updates or deletes a secrets/root/content row. No-op for format_version 1."""
        if self.params.format_version == 1:
            return
        manifest = self._read_manifest()
        actual_ids = {row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()}
        file_ids = sorted(actual_ids - {self.params_id, self.manifest_id, self.keyslots_id,
                                        self.secrets_id, self.root_folder_id})
        new_manifest = dict(manifest)
        new_manifest["generation"] = manifest["generation"] + 1
        new_manifest["file_ids"] = file_ids
        self._write_manifest(new_manifest, cursor)

    @staticmethod
    def reclaimable_bytes_of(conn: sqlite3.Connection) -> int:
        """Bytes of this sqlite database that a VACUUM would give back, measured the cheap way:
        PRAGMA freelist_count * PRAGMA page_size. Both pragmas read the sqlite file header and
        freelist bookkeeping only - nothing encrypted, and no need to actually run a VACUUM
        just to find out how much it would save. That is also why `cl info` can report this
        figure without a passphrase, exactly like the rest of its unauthenticated fields.

        A staticmethod taking an explicit connection so Luggage.inspect() (a classmethod with
        no open Luggage, and no passphrase) can reuse it against its own read-only connection.
        """
        cursor = conn.cursor()
        freelist_count = cursor.execute("PRAGMA freelist_count").fetchone()[0]
        page_size = cursor.execute("PRAGMA page_size").fetchone()[0]
        return int(freelist_count) * int(page_size)

    def reclaimable_bytes(self) -> int:
        """Bytes this Luggage's file would give back if compacted. See reclaimable_bytes_of."""
        return self.reclaimable_bytes_of(self.db_conn)

    def _compaction_is_due(self) -> bool:
        """Whether an automatic compaction should run right now - both conditions, never
        either alone (see compaction_cooldown_generations/compaction_min_reclaimable_fraction
        and ROADMAP.md's "Database compaction" item):

        1. at least compaction_cooldown_generations mutating operations have happened since
           the last compaction actually ran, and
        2. at that point, reclaimable space is at least compaction_min_reclaimable_fraction of
           the current file size.

        If the cooldown has elapsed but there is still little to reclaim, nothing happens and
        last_compacted_generation is deliberately NOT moved forward - so the cheap check runs
        again on the very next operation rather than waiting another full cooldown. Checking
        costs two PRAGMA reads, so only the expensive compaction it might trigger needs
        throttling, not the check itself.

        Always False for format_version 1, which has no manifest and therefore no generation
        counter to measure a cooldown against - it never auto-compacts. compact(force=True)
        still works for it.
        """
        if self.params.format_version == 1:
            return False
        manifest = self._read_manifest()
        generation = manifest["generation"]
        # Absent on any manifest predating this feature - treat as "never compacted", i.e. 0,
        # exactly like nonce_counter's own absent-means-nothing-reserved-yet convention.
        last_compacted = manifest.get("last_compacted_generation", 0)
        if generation - last_compacted < self.compaction_cooldown_generations:
            return False
        file_size = os.path.getsize(self.path)
        if file_size <= 0:
            return False
        return self.reclaimable_bytes() >= self.compaction_min_reclaimable_fraction * file_size

    def _maybe_auto_compact(self) -> None:
        """Automatic-compaction hook. Call right AFTER (never inside) the commit of a mutating
        operation - VACUUM cannot run inside a transaction at all (sqlite3.OperationalError:
        cannot VACUUM from within a transaction), so compaction can never be folded into the
        same atomic unit as the write that triggered it; it always runs as a separate step,
        strictly after that write has already committed on its own. That is safe precisely
        because compact() is itself atomic (see its docstring): the triggering write is already
        durable, and the compaction either completes entirely or leaves the file untouched.

        Never propagates a compaction failure to the caller: the user's write already
        succeeded, and failing to reclaim some free pages must not turn a successful `set` into
        an error. A failed attempt simply leaves last_compacted_generation where it was, so the
        next mutating operation tries again.
        """
        try:
            if self._compaction_is_due():
                self.compact()
        except Exception as ex:
            warnings.warn(f"Automatic compaction of {self.path} failed and was skipped "
                          f"({type(ex).__name__}: {ex}). The Luggage itself is unaffected.",
                          stacklevel=2)

    def compact(self, force: bool = False) -> dict:
        """Reclaim unused space in this Luggage's file (sqlite pages freed by deletes/updates
        and never returned to the filesystem), atomically.

        :param force: if False (the default), compact only if it is actually due - see
          _compaction_is_due (both the operation cooldown and the reclaimable-space threshold,
          and never for format_version 1). If True, compact unconditionally, bypassing both
          checks; works for every format_version.
        :return: {"compacted": bool, "size_before": int, "size_after": int,
          "reclaimable_before": int} - size_after equals size_before when nothing was done.

        Atomicity (the whole point of doing it this way) uses this project's *other*
        established atomicity pattern - temp file + os.replace() - rather than a single sqlite
        transaction, since VACUUM cannot run inside a transaction at all:

        1. `VACUUM INTO <sibling tmp path>` on this same, already-open connection builds a
           fully compacted copy at a new path without touching the original file at all. A
           crash at any point up to here is a pure no-op for the real file.
        2. `PRAGMA integrity_check` on the copy, before trusting it enough to swap it in.
        3. `os.replace()` - atomic rename within one directory (hence one filesystem, by
           construction), so only the pre- or the post-swap file is ever visible at this path,
           never a partial one.
        4. Close self.db_conn and reconnect. This step is NOT optional: a connection held open
           across the swap still reads (through its now-unlinked old inode, which makes it look
           like it still works) but fails outright on the next write - it is silently stale.
           The advisory lock held on the old inode is likewise re-taken on the new file, so a
           second process cannot open this Luggage concurrently just because the inode it was
           locking got replaced underneath it.

        The temp copy is built inside a fresh 0700 directory next to the Luggage, so it is
        never briefly group/world-readable under the process umask - same reasoning as
        create_new/backup pre-creating their files 0600 - and is removed again whether or not
        the compaction succeeds.
        """
        if getattr(self, "db_conn", None) is None:
            raise LuggageClosedError("Cannot compact a closed Luggage.")

        size_before = os.path.getsize(self.path)
        reclaimable_before = self.reclaimable_bytes()
        if not force and not self._compaction_is_due():
            return {"compacted": False, "size_before": size_before, "size_after": size_before,
                    "reclaimable_before": reclaimable_before}

        # VACUUM refuses to run inside a transaction; make sure nothing is pending first.
        self.db_conn.commit()

        parent_dir = os.path.dirname(os.path.abspath(self.path))
        tmp_dir = tempfile.mkdtemp(prefix=".cryptoluggage-compact-", dir=parent_dir)
        try:
            tmp_path = os.path.join(tmp_dir, os.path.basename(self.path))
            self.db_conn.execute("VACUUM INTO ?", (tmp_path,))

            check_conn = sqlite3.connect(tmp_path)
            try:
                integrity = check_conn.execute("PRAGMA integrity_check").fetchone()[0]
            finally:
                check_conn.close()
            if integrity != "ok":
                raise LuggageIntegrityError(
                    f"The compacted copy of {self.path} failed PRAGMA integrity_check "
                    f"({integrity!r}). Nothing was replaced - the original file is untouched.")

            # Carry the original's permission bits over rather than whatever mkdtemp's 0700
            # parent plus sqlite's own umask handling happened to produce.
            os.chmod(tmp_path, stat.S_IMODE(os.stat(self.path).st_mode))
            os.replace(tmp_path, self.path)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        self._reconnect_after_swap()

        # Record that a compaction actually ran, so the cooldown restarts from here (see
        # _compaction_is_due). format_version 1 has no manifest to record it in, and never
        # auto-compacts anyway.
        if self.params.format_version >= 2:
            cursor = self.db_conn.cursor()
            manifest = self._read_manifest()
            new_manifest = dict(manifest)
            new_manifest["last_compacted_generation"] = manifest["generation"]
            self._write_manifest(new_manifest, cursor)
            self.db_conn.commit()

        return {"compacted": True, "size_before": size_before,
                "size_after": os.path.getsize(self.path),
                "reclaimable_before": reclaimable_before}

    def _reconnect_after_swap(self) -> None:
        """Replace self.db_conn (and the advisory lock) with fresh ones against whatever file
        is now at self.path, after compact()'s os.replace(). See compact() step 4 for why the
        old connection cannot simply be kept.

        The new lock is acquired BEFORE the old one is released, so this process never briefly
        stops holding a lock on its own Luggage (the two locks sit on different inodes, so they
        cannot conflict with each other).
        """
        self.db_conn.close()

        new_lock = portalocker.Lock(filename=self.path, mode="r")
        new_lock.acquire(timeout=0.1)
        old_lock = getattr(self, "lock", None)
        if old_lock is not None:
            old_lock.release()
        self.lock = new_lock

        self.db_conn = sqlite3.connect(self.path)
        self.db_conn.cursor().execute("PRAGMA secure_delete = ON")

    def _verify_manifest_matches_disk(self) -> None:
        """format_version >= 2 only. Raise LuggageIntegrityError if the set of ids actually
        present in token_store does not match the authenticated manifest - this is what
        detects a row having been deleted or an extra row injected by someone with write
        access to the file but not the passphrase (see SECURITY-REVIEW finding 2)."""
        manifest = self._read_manifest()
        cursor = self.db_conn.cursor()
        actual_ids = {row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()
                      if row[0] not in (self.params_id, self.manifest_id, self.keyslots_id)}
        expected_ids = set(manifest["file_ids"]) | {self.secrets_id, self.root_folder_id}
        if actual_ids != expected_ids:
            raise LuggageIntegrityError(
                f"Luggage integrity check failed: on-disk rows {sorted(actual_ids)} do not "
                f"match the authenticated manifest's expected rows {sorted(expected_ids)}. "
                f"The Luggage may have been tampered with (a row was deleted, added, or "
                f"swapped) - refusing to open.")

        # The keyslot row is excluded from the id comparison above (it is not a content row),
        # so the manifest covers it by digest instead - this is what detects a keyslot having
        # been deleted, corrupted, or silently swapped by someone with write access to the file
        # but no way to unlock it. An attacker cannot forge a *working* slot without already
        # knowing the master key, so the risk here is availability/integrity, not
        # confidentiality; it is covered for exactly the same consistency reason every other
        # row is.
        if self.params.envelope_version is not None:
            recorded_digest = manifest.get("keyslots_digest")
            actual_digest = self._keyslots_digest_of(self._read_keyslots_raw())
            if recorded_digest is None:
                raise LuggageIntegrityError(
                    "This Luggage declares envelope encryption, but its authenticated manifest "
                    "records no keyslot digest. The Luggage may have been tampered with - "
                    "refusing to open.")
            if not hmac.compare_digest(recorded_digest, actual_digest):
                raise LuggageIntegrityError(
                    "Luggage integrity check failed: the keyslot row does not match the digest "
                    "recorded in the authenticated manifest. A keyslot may have been added, "
                    "removed or modified by someone with write access to this file - refusing "
                    "to open.")

    # --- Envelope encryption / keyslots ------------------------------------------------------

    @property
    def envelope_active(self) -> bool:
        """Whether this Luggage's master key is a random key wrapped in keyslots (True), or
        derived straight from the passphrase as it always was (False). See KeyslotFactor."""
        return self.params.envelope_version is not None

    @staticmethod
    def _keyslots_digest_of(raw: bytes) -> str:
        """sha256 (hex) of the keyslot row's exact on-disk bytes - what the manifest records so
        that deleting or corrupting a slot is detected at the next open, exactly like any other
        row's presence is."""
        return hashlib.sha256(raw).hexdigest()

    @classmethod
    def _parse_keyslots(cls, raw: bytes) -> list:
        """Parse the keyslot row's bytes into a list of slot dicts, size-capped first."""
        if len(raw) > cls.max_keyslots_row_bytes:
            raise LuggageIntegrityError(
                f"This Luggage's keyslot row is {len(raw)} bytes, over the "
                f"{cls.max_keyslots_row_bytes}-byte limit - refusing to parse it. The file may "
                f"be corrupted or tampered with.")
        try:
            slots = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as ex:
            raise LuggageIntegrityError(
                f"Could not parse this Luggage's keyslot row: {ex}") from ex
        if not isinstance(slots, list) or not all(isinstance(slot, dict) for slot in slots):
            raise LuggageIntegrityError(
                "This Luggage's keyslot row is not a JSON array of objects.")
        return slots

    @classmethod
    def _read_keyslots_raw_from(cls, conn: sqlite3.Connection) -> bytes:
        """The keyslot row's exact bytes, from an arbitrary connection (so _open can read it
        before a Luggage instance exists)."""
        cursor = conn.cursor()
        cursor.execute("SELECT token FROM token_store WHERE id=?", (cls.keyslots_id,))
        row = cursor.fetchone()
        if row is None:
            raise LuggageIntegrityError(
                "This Luggage's parameters declare envelope encryption, but its keyslot row is "
                "missing. Every way of unlocking it lives in that row - refusing to continue. "
                "Restore a backup of the file.")
        return bytes(row[0])

    def _read_keyslots_raw(self) -> bytes:
        return self._read_keyslots_raw_from(self.db_conn)

    def _read_keyslots(self) -> list:
        return self._parse_keyslots(self._read_keyslots_raw())

    def _write_keyslots(self, slots: list, cursor) -> None:
        """Write (but do not commit) the keyslot row, and refresh this session's cached digest
        of it.

        The cached digest - not a fresh re-read of the on-disk row - is what every subsequent
        manifest write records (see _write_manifest). Re-reading and re-hashing this row on
        every single mutating operation would be a real cost for no real gain: tampering with
        it mid-session is still caught, at the next open, by the same manifest-vs-disk check
        that catches every other kind of row tampering - the same latency the rollback detector
        already accepts ("checked at open time, not on every write").
        """
        raw = json.dumps(slots).encode("utf-8")
        if len(raw) > self.max_keyslots_row_bytes:
            raise KeyslotError(
                f"The resulting keyslot row would be {len(raw)} bytes, over the "
                f"{self.max_keyslots_row_bytes}-byte limit. Revoke an unused keyslot first.")
        cursor.execute("INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                       (self.keyslots_id, raw))
        self._keyslots_digest = self._keyslots_digest_of(raw)

    @staticmethod
    def _wrap_master_key(master_key: bytes, kek: bytes, luggage_id, slot_id: str,
                         slot_type: str) -> str:
        """Encrypt master_key under this slot's KEK, returned base64-encoded for JSON storage.

        A random nonce is deliberately right here (rather than a counter): every KEK is unique
        to one slot - a passphrase slot derives its own fresh salt at enrollment, a device slot
        its own per-Luggage challenge response - and encrypts exactly one message under it, so
        there is no counter to keep, and nothing to collide with.
        """
        token = LuggageAEAD(kek).encrypt_binary(
            master_key, aad=_keyslot_wrap_aad(luggage_id, slot_id, slot_type))
        return base64.b64encode(token).decode("utf-8")

    @staticmethod
    def _unwrap_master_key(slot: dict, kek: bytes, luggage_id):
        """Try to unwrap slot's master key with kek. Returns the master key bytes, or None if
        this KEK is not the one this slot was wrapped with (AEAD tag mismatch) or the slot is
        malformed - never raises for either, since trying every slot in turn until one
        authenticates IS the unlock procedure (see KeyslotFactor)."""
        try:
            token = base64.b64decode(slot["wrapped_key"], validate=True)
            slot_id, slot_type = slot["slot_id"], slot["type"]
            if not isinstance(slot_id, str) or not isinstance(slot_type, str):
                return None
        except (KeyError, TypeError, ValueError, binascii.Error):
            return None
        try:
            master_key = LuggageAEAD(kek).decrypt_binary(
                token, aad=_keyslot_wrap_aad(luggage_id, slot_id, slot_type))
        except BadPasswordOrCorruptedException:
            return None
        if len(master_key) != LuggageAEAD.key_length_bytes:
            return None
        return master_key

    @classmethod
    def _master_key_from_keyslots(cls, slots: list, factor: KeyslotFactor, luggage_id) -> tuple:
        """Unlock: derive factor's KEK for each enrolled slot of a type this factor can supply,
        try it against that slot's wrapped key, and return the first master key that
        authenticates.

        No plaintext identifier is ever consulted to pick a slot - the trial IS the lookup (the
        same approach LUKS uses for its own passphrase keyslots), which is what lets a device
        keyslot store no identifying information in the clear at all. Cheap in practice: a
        Luggage realistically has a handful of slots, and only those matching this factor's own
        type are tried.

        :return: (master_key, slot_id) - which slot actually opened is remembered so that a
          later change_passphrase knows which one to rewrap.
        :raises BadPasswordOrCorruptedException: if no enrolled slot accepts this factor - the
          same exception a wrong passphrase produces on a non-envelope Luggage, so every
          caller's existing error handling keeps working unchanged.
        """
        kek_cache = {}
        for slot in slots:
            if slot.get("type") != factor.slot_type:
                continue
            slot_params = slot.get("params", {})
            # Two slots enrolled with identical KDF parameters (unusual, but possible) must not
            # pay for the same expensive derivation twice.
            cache_key = json.dumps(slot_params, sort_keys=True)
            if cache_key not in kek_cache:
                try:
                    kek_cache[cache_key] = factor.kek(luggage_id, slot_params)
                except KeyslotError:
                    continue
            master_key = cls._unwrap_master_key(slot, kek_cache[cache_key], luggage_id)
            if master_key is not None:
                return master_key, slot.get("slot_id")
        raise BadPasswordOrCorruptedException(
            "No enrolled keyslot accepted this passphrase (or this device).")

    @staticmethod
    def _label_aead(master_key: bytes) -> LuggageAEAD:
        """The cipher for a keyslot's label: AES-256-GCM under the Luggage's master key,
        regardless of format_version (format_version 1's Fernet wrapper applies to content
        rows, not to this). Labels are therefore readable by, and only by, whoever has already
        unlocked the Luggage through some slot."""
        return LuggageAEAD(master_key)

    @classmethod
    def _new_keyslot(cls, master_key: bytes, factor: KeyslotFactor, luggage_id,
                     format_version: int, label_nonce: bytes = None) -> dict:
        """Build a complete, ready-to-store keyslot object wrapping master_key under factor.

        :param label_nonce: the nonce for the label's encryption under the master key. Callers
          holding a nonce counter for this key MUST pass a value drawn from it - and, while
          content rows are being (re-)encrypted under a brand-new master key, from that same
          local, fresh counter, NOT from the Luggage's persisted nonce_counter: that persisted
          value still belongs to the old key's nonce space, and on a file that never had one it
          would hand the label nonce 1 - the very nonce the first re-encrypted content row is
          about to use under the same new key, i.e. a genuine AES-GCM (key, nonce) reuse.
          None (format_version 1, which keeps no counter) falls back to a random nonce.
        """
        slot_id = secrets.token_hex(16)
        slot_params = factor.new_slot_params()
        kek = factor.kek(luggage_id, slot_params)
        label = json.dumps({
            "type": factor.slot_type,
            # Automatically computed at enrollment, never typed by a human: for a device
            # factor, the empty-challenge response - a stable fingerprint of "which physical
            # device is this", constant across every Luggage that device ever touches, while
            # the slot's KEK (the luggage_id-challenged response) differs per Luggage. None for
            # a passphrase. Stored ONLY here, inside the master-key-encrypted label.
            "device_id": factor.device_id(),
            "created": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }).encode("utf-8")
        return {
            "type": factor.slot_type,
            "slot_id": slot_id,
            "params": slot_params,
            "wrapped_key": cls._wrap_master_key(
                master_key, kek, luggage_id, slot_id, factor.slot_type),
            "label": base64.b64encode(cls._label_aead(master_key).encrypt_binary(
                label, aad=_keyslot_label_aad(luggage_id, slot_id, format_version),
                nonce=label_nonce)).decode("utf-8"),
        }

    def _decrypt_keyslot_label(self, slot: dict) -> dict:
        """Decrypt one slot's label with this Luggage's master key.
        :raises BadPasswordOrCorruptedException: if it does not authenticate."""
        token = base64.b64decode(slot["label"], validate=True)
        plaintext = self._label_aead(self._raw_master_key_bytes()).decrypt_binary(
            token, aad=_keyslot_label_aad(
                self.params.luggage_id, slot["slot_id"], self.params.format_version))
        label = json.loads(plaintext)
        if not isinstance(label, dict):
            raise BadPasswordOrCorruptedException("A keyslot label is not a JSON object.")
        return label

    def list_keyslots(self) -> list:
        """Describe every enrolled keyslot of this (already unlocked) Luggage.

        :return: a list of {"slot_id", "type", "device_id", "created"} dicts, in on-disk order.
          "type"/"device_id"/"created" come from the slot's label, decrypted with the master
          key - so they are authenticated, not merely read out of the plaintext structure. A
          slot whose label does not decrypt (corrupted, or tampered with) is still listed, with
          "label_error" instead, rather than failing the whole listing: the point of this
          command is often to find out what is wrong with a Luggage.
        :raises KeyslotError: if this Luggage has no envelope (nothing to list).
        """
        if not self.envelope_active:
            raise KeyslotError(
                "This Luggage does not use envelope encryption, so it has no keyslots - its "
                "master key is derived directly from its passphrase. See enable_envelope().")
        listed = []
        for slot in self._read_keyslots():
            entry = {"slot_id": slot.get("slot_id"), "type": slot.get("type")}
            try:
                label = self._decrypt_keyslot_label(slot)
            except (BadPasswordOrCorruptedException, KeyError, TypeError, ValueError,
                    binascii.Error, json.JSONDecodeError) as ex:
                entry["label_error"] = str(ex) or type(ex).__name__
            else:
                entry.update({"type": label.get("type", entry["type"]),
                             "device_id": label.get("device_id"),
                             "created": label.get("created")})
            listed.append(entry)
        return listed

    def find_keyslot_for_factor(self, factor: KeyslotFactor):
        """Return the slot_id of the keyslot this factor opens, or None if it opens none.

        Used to answer "is this passphrase/device already enrolled?", and to confirm "this
        physical device is the one behind slot N" without trusting any plaintext identifier.
        The unwrapped key is compared against this Luggage's actual master key in constant
        time, so this never leaks, by timing, how much of a candidate key matched.
        """
        if not self.envelope_active:
            raise KeyslotError("This Luggage does not use envelope encryption.")
        current = self._raw_master_key_bytes()
        for slot in self._read_keyslots():
            if slot.get("type") != factor.slot_type:
                continue
            try:
                kek = factor.kek(self.params.luggage_id, slot.get("params", {}))
            except KeyslotError:
                continue
            candidate = self._unwrap_master_key(slot, kek, self.params.luggage_id)
            if candidate is not None and hmac.compare_digest(candidate, current):
                return slot.get("slot_id")
        return None

    def enroll_keyslot(self, factor: KeyslotFactor) -> str:
        """Add a new keyslot that unlocks this Luggage with factor (a passphrase today; a
        FIDO2/TPM factor once those workstreams land).

        The master key itself is untouched - it is simply wrapped one more time - so no content
        row is rewritten, every existing keyslot keeps working, and this is cheap regardless of
        how large the Luggage is. One transaction, like every other multi-part update here: the
        keyslot row and the manifest bump either both land or neither does.

        :return: the new slot's slot_id.
        :raises KeyslotError: if this Luggage has no envelope, or factor is already enrolled
          (silently adding a second slot for the same passphrase would just be a footgun).
        """
        if not self.envelope_active:
            raise KeyslotError(
                "This Luggage does not use envelope encryption, so keyslots cannot be enrolled "
                "on it. Call enable_envelope() first.")
        if self.find_keyslot_for_factor(factor) is not None:
            raise KeyslotError(
                "That passphrase (or device) already opens one of this Luggage's keyslots - "
                "nothing to do. Enroll a different one, or revoke the existing slot first.")

        slots = self._read_keyslots()
        cursor = self.db_conn.cursor()
        try:
            label_nonce = None
            if self.params.format_version >= 2:
                label_nonce = self._next_nonce_counter(cursor).to_bytes(12, "big")
            slot = self._new_keyslot(
                master_key=self._raw_master_key_bytes(), factor=factor,
                luggage_id=self.params.luggage_id, format_version=self.params.format_version,
                label_nonce=label_nonce)
            self._write_keyslots(slots + [slot], cursor)
            self._bump_manifest(cursor)
        except Exception:
            self.db_conn.rollback()
            # The cached digest may have been updated before the failure; restore it from what
            # is actually (still) on disk, so later manifest writes record the truth.
            self._keyslots_digest = self._keyslots_digest_of(self._read_keyslots_raw())
            raise
        self.db_conn.commit()
        self._maybe_auto_compact()
        return slot["slot_id"]

    def revoke_keyslot(self, slot_id: str) -> None:
        """Remove the keyslot with this slot_id, so its factor no longer opens this Luggage.

        Refuses to remove the last remaining slot: a Luggage with an envelope and no keyslot is
        permanently unopenable, and there is no passphrase fallback to drop back to (the master
        key is random, and the only copies of it are the wrapped ones). Note that revoking a
        slot does NOT change the master key - anyone who already extracted it keeps it; this
        removes a way IN, it does not re-key the contents (see ROADMAP.md on why a "deep"
        master-key rotation is deliberately not offered).

        :raises KeyslotError: if there is no envelope, no such slot, or it is the last one.
        """
        if not self.envelope_active:
            raise KeyslotError("This Luggage does not use envelope encryption.")
        slots = self._read_keyslots()
        remaining = [slot for slot in slots if slot.get("slot_id") != slot_id]
        if len(remaining) == len(slots):
            raise KeyslotError(f"This Luggage has no keyslot with slot_id {slot_id!r}.")
        if not remaining:
            raise KeyslotError(
                "Refusing to revoke the last remaining keyslot: that would leave this Luggage "
                "with no way to unlock it at all, permanently. Enroll another keyslot first.")
        cursor = self.db_conn.cursor()
        try:
            self._write_keyslots(remaining, cursor)
            self._bump_manifest(cursor)
        except Exception:
            self.db_conn.rollback()
            self._keyslots_digest = self._keyslots_digest_of(self._read_keyslots_raw())
            raise
        self.db_conn.commit()
        self._maybe_auto_compact()

    def _rewrap_keyslot_for_new_passphrase(self, new_passphrase: "Passphrase",
                                           params: "LuggageParams") -> None:
        """change_passphrase for an envelope Luggage: rewrap one keyslot under the new
        passphrase, leaving the master key - and therefore every content row, and every other
        enrolled keyslot - completely untouched.

        This is the only re-keying operation an envelope Luggage has, deliberately: a "deep"
        rotation that generated a brand-new master key and rewrapped every slot under it was
        designed and then explicitly cancelled (see ROADMAP.md), because any slot whose factor
        is not physically present at rotation time - a hardware key that happens not to be
        plugged in - would be silently dropped rather than carried forward. Rewrapping one slot
        cannot lose anything.

        Which slot: the one this session actually unlocked with, when that was a passphrase
        slot (the intuitive "change MY passphrase"). If this session was unlocked by some other
        factor, the single existing passphrase slot is rewrapped, or - if there is none - a new
        passphrase slot is enrolled; several passphrase slots with no way to tell which one was
        meant is the one ambiguous case, and it raises rather than guessing.
        """
        slots = self._read_keyslots()
        passphrase_slot_indices = [i for i, slot in enumerate(slots)
                                   if slot.get("type") == PassphraseFactor.slot_type]
        target_index = next(
            (i for i in passphrase_slot_indices
             if slots[i].get("slot_id") == getattr(self, "_unlocked_slot_id", None)), None)
        if target_index is None:
            if len(passphrase_slot_indices) > 1:
                raise KeyslotError(
                    "This Luggage has several passphrase keyslots and this session was not "
                    "unlocked with any of them, so there is no way to tell which one should be "
                    "changed. Revoke the ones you do not want, or enroll/revoke explicitly.")
            target_index = passphrase_slot_indices[0] if passphrase_slot_indices else None

        factor = PassphraseFactor(new_passphrase, params=params)
        master_key = self._raw_master_key_bytes()

        cursor = self.db_conn.cursor()
        old_params, old_keyslots_digest = self.params, self._keyslots_digest
        try:
            label_nonce = None
            if self.params.format_version >= 2:
                label_nonce = self._next_nonce_counter(cursor).to_bytes(12, "big")
            new_slot = self._new_keyslot(
                master_key=master_key, factor=factor, luggage_id=params.luggage_id,
                format_version=params.format_version, label_nonce=label_nonce)
            new_slots = list(slots)
            if target_index is None:
                new_slots.append(new_slot)
            else:
                new_slots[target_index] = new_slot

            self._save_params(luggage_params=params, db_conn=self.db_conn, db_cursor=cursor)
            self._write_keyslots(new_slots, cursor)
            self._bump_manifest(cursor)
        except Exception:
            self.db_conn.rollback()
            self.params, self._keyslots_digest = old_params, old_keyslots_digest
            raise
        self.db_conn.commit()
        self.params = params
        self._unlocked_slot_id = new_slot["slot_id"]
        # The master key did not change, so the signing key the rollback record is signed with
        # did not either - unlike the non-envelope path, there is nothing to re-sign here.
        self._maybe_auto_compact()

    def enable_envelope(self, factor: KeyslotFactor = None, passphrase: "Passphrase" = None):
        """Retrofit envelope encryption onto an existing Luggage that does not have it.

        Only needed for a Luggage created before this became the default (every Luggage created
        by cryptoluggage >= 4.0.0 already has one - see create_new): the master key stops being
        derived from the passphrase and becomes a fresh random key, wrapped in one initial
        keyslot. Unlike enroll_keyslot, this genuinely re-encrypts every content row, since the
        key those rows are encrypted under is changing.

        One transaction, like change_passphrase: params, every content row, the keyslot row and
        the manifest either all land or none do.

        :param factor: the factor for the initial keyslot. Defaults to a PassphraseFactor built
          from passphrase with this version's strongest KDF settings.
        :param passphrase: convenience shorthand for factor=PassphraseFactor(passphrase).
          Exactly one of factor/passphrase must be given.
        :raises KeyslotError: if this Luggage already has an envelope.
        """
        if self.envelope_active:
            raise KeyslotError("This Luggage already uses envelope encryption.")
        if (factor is None) == (passphrase is None):
            raise KeyslotError("Pass exactly one of factor= or passphrase=.")
        if factor is None:
            factor = PassphraseFactor(passphrase)

        params = LuggageParams(
            master_key_salt=self.params.master_key_salt,
            master_key_iterations=self.params.master_key_iterations,
            format_version=self.params.format_version, kdf=self.params.kdf,
            argon2_memory_cost_kib=self.params.argon2_memory_cost_kib,
            argon2_time_cost=self.params.argon2_time_cost,
            argon2_parallelism=self.params.argon2_parallelism,
            luggage_id=self.params.luggage_id,
            envelope_version=LuggageParams.current_envelope_version)

        # A genuinely random, independent master key - the whole point of the envelope.
        master_key = secrets.token_bytes(LuggageAEAD.key_length_bytes)
        if params.format_version == 1:
            new_master_fernet = LuggageFernet(key=base64.urlsafe_b64encode(master_key))
            new_master_aead = None
        else:
            new_master_fernet = None
            new_master_aead = LuggageAEAD(key=master_key)

        old_params = self.params
        old_format_version = self.params.format_version
        old_master_fernet, old_master_aead = self.master_fernet, self.master_aead
        old_manifest = self._read_manifest() if old_format_version >= 2 else None
        old_keyslots_digest = getattr(self, "_keyslots_digest", None)

        cursor = self.db_conn.cursor()
        self._save_params(luggage_params=params, db_conn=self.db_conn, db_cursor=cursor)

        # A fresh key means a fresh nonce space: this LOCAL counter starts at 1, exactly as
        # create_new/change_passphrase/upgrade_format do for their own fresh keys. Everything
        # encrypted under the new key below - every content row, the new slot's label, and the
        # manifest - draws from it, and nothing draws from the persisted nonce_counter, which
        # still belongs to the OLD key's nonce space at this point.
        nonce_counter = 0
        try:
            ids = [row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()]
            for token_id in ids:
                if token_id in (self.params_id, self.manifest_id, self.keyslots_id):
                    continue
                cur = self.db_conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
                row = cur.fetchone()
                if row is None:
                    continue
                try:
                    decrypted = self._crypto_decrypt(
                        old_format_version, old_master_fernet, old_master_aead, token_id, row[0])
                except Exception as ex:
                    raise BadPasswordOrCorruptedException(
                        f"Failed to decrypt token id {token_id}: {ex}")
                nonce = None
                if params.format_version >= 2:
                    nonce_counter += 1
                    nonce = nonce_counter.to_bytes(12, "big")
                new_blob = self._crypto_encrypt(
                    params.format_version, new_master_fernet, new_master_aead, token_id,
                    decrypted, nonce=nonce)
                cursor.execute("UPDATE token_store SET token=? WHERE id=?", (new_blob, token_id))

            label_nonce = None
            if params.format_version >= 2:
                nonce_counter += 1
                label_nonce = nonce_counter.to_bytes(12, "big")
            slot = self._new_keyslot(
                master_key=master_key, factor=factor, luggage_id=params.luggage_id,
                format_version=params.format_version, label_nonce=label_nonce)

            # Switch the instance over before writing the keyslot/manifest rows, which encrypt
            # under the NEW key material. Restored below if anything fails.
            self.params, self.master_fernet, self.master_aead = (
                params, new_master_fernet, new_master_aead)
            self._write_keyslots([slot], cursor)

            if params.format_version >= 2:
                nonce_counter += 1
                new_manifest = dict(old_manifest)
                new_manifest["generation"] = old_manifest["generation"] + 1
                new_manifest["nonce_counter"] = nonce_counter
                new_manifest["keyslots_digest"] = self._keyslots_digest
                manifest_token = self._crypto_encrypt(
                    params.format_version, None, new_master_aead, self.manifest_id,
                    json.dumps(new_manifest).encode("utf-8"),
                    nonce=nonce_counter.to_bytes(12, "big"))
                cursor.execute("UPDATE token_store SET token=? WHERE id=?",
                              (manifest_token, self.manifest_id))
        except Exception:
            # Nothing has been committed: rolling back undoes the params write above (and any
            # re-encrypted row) too. Put this in-memory instance back exactly as it was, so a
            # caller that catches this keeps using a Luggage consistent with what is on disk.
            self.db_conn.rollback()
            self.params = old_params
            self.master_fernet, self.master_aead = old_master_fernet, old_master_aead
            self._keyslots_digest = old_keyslots_digest
            raise

        self.db_conn.commit()
        self._unlocked_slot_id = slot["slot_id"]
        # Cached secrets/tree objects hold no key material, but the rollback record must be
        # rewritten under the new master key right away rather than waiting for the next open -
        # same reasoning (and the same call) as change_passphrase's.
        if new_master_aead is not None:
            self._check_and_update_rollback_detector(accept_rollback=True)
        self._maybe_auto_compact()

    def _read_rollback_detector(self):
        """Read this machine's local rollback-detector record for this Luggage (if any), and
        check whether it still verifies under the current passphrase. Never writes anything.

        :return: (verified, stored_info, current_generation) - stored_info is the record's
          "info" dict (see _rollback_detector_info) if, and only if, its signature verifies;
          None otherwise (missing, corrupted, or signed under a different/stale key - all
          treated identically, see the module-level comment above _rollback_detector_path_for
          for why that's deliberate rather than an oversight).
        """
        path = _rollback_detector_path_for(self.params.luggage_id)
        current_generation = self._read_manifest()["generation"]

        stored_info, record = None, None
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    loaded = json.load(f)
                candidate_info, candidate_record = loaded["info"], loaded["record"]
                if isinstance(candidate_info, dict) and isinstance(candidate_record, dict):
                    stored_info, record = candidate_info, candidate_record
            except (json.JSONDecodeError, KeyError, TypeError, OSError):
                stored_info, record = None, None

        verified = False
        if stored_info is not None:
            try:
                verified = self.verify_signature(_canonical_record_bytes(stored_info), record)
            except (KeyError, TypeError):
                verified = False

        return verified, (stored_info if verified else None), current_generation

    def check_rollback_detector(self) -> dict:
        """Non-mutating primitive: checks this machine's local rollback-detector record
        against this Luggage's current state, without writing anything - safe to call any
        number of times, e.g. `cl info --check`. See PossibleRollbackDetected for exactly
        what "rollback" means here.

        :return: {"rollback_detected": bool, "current_generation": int|None,
          "recorded_generation": int|None}. "recorded_generation" is None whenever there is
          no verifiable local record at all (new machine, cleared local state, or a
          passphrase change since it was last written - all treated as "nothing to compare",
          never as a rollback signal by themselves) - "rollback_detected" is then always
          False too. Both generation fields are None, and rollback_detected is always False,
          if this Luggage has no luggage_id (format_version 1, or a format_version 2 file
          predating item 16) - there is nothing to check.
        """
        if self.params.format_version < 2 or self.params.luggage_id is None:
            return {"rollback_detected": False, "current_generation": None,
                   "recorded_generation": None}
        verified, stored_info, current_generation = self._read_rollback_detector()
        recorded_generation = stored_info["generation"] if verified else None
        rollback_detected = (recorded_generation is not None
                             and current_generation < recorded_generation)
        return {"rollback_detected": rollback_detected,
               "current_generation": current_generation,
               "recorded_generation": recorded_generation}

    def _check_and_update_rollback_detector(self, accept_rollback: bool = False) -> None:
        """format_version >= 2 only, and only once this Luggage has a luggage_id (item 16;
        an older v2 file without one simply skips this until its next change_passphrase/
        upgrade_format assigns it one). See PossibleRollbackDetected for exactly what this
        does and does not guarantee.

        :param accept_rollback: if a rollback is detected and this is True, do not raise -
          instead treat the current (lower) generation as the new locally-trusted baseline
          and rewrite the local record to match. Only pass True once a human (or an
          equivalently informed caller) has explicitly confirmed the rollback is intentional.
        :raises PossibleRollbackDetected: if the current generation is behind the generation
          recorded in a still-verifying local record, and accept_rollback is False.

        Also sets self.rollback_check_at_open to the same shape check_rollback_detector()
        returns, snapshotted before the local record below is (re)written.
        """
        # NOTE on granularity: this runs at __init__ time (and right after a re-key), not on
        # every individual write - it records the generation seen when the Luggage was
        # OPENED, not necessarily the latest one reached by writes made during that same
        # session. A rollback to a generation between two writes of the same still-open
        # session will not be caught until the NEXT open. This is a deliberate simplicity/
        # cost tradeoff (avoids a local-state write on every secret/file mutation), fits the
        # "local trust anchor, not a cryptographic guarantee" framing, and is documented in
        # the README.
        if self.params.luggage_id is None:
            return

        verified, stored_info, current_generation = self._read_rollback_detector()
        recorded_generation = stored_info["generation"] if verified else None
        rollback_detected = (recorded_generation is not None
                             and current_generation < recorded_generation)
        # Captured BEFORE the local record is (re)written below, so a caller reporting this
        # right after open (the interactive shell's auto-display/`info` command) shows what
        # was actually found - "not present"/"invalid" - rather than the self-healed "valid"
        # state the record is about to be rewritten to regardless of outcome.
        self.rollback_check_at_open = {
            "rollback_detected": rollback_detected,
            "current_generation": current_generation,
            "recorded_generation": recorded_generation,
        }

        if recorded_generation is not None and current_generation < recorded_generation:
            if not accept_rollback:
                raise PossibleRollbackDetected(self.path, current_generation, recorded_generation)
            # Accepted: this exact moment is the one place two branches sharing this
            # Luggage's nonce_counter sequence (see ROADMAP.md's nonce-safety item) could end
            # up coexisting - the discarded, higher-generation branch this rollback moved
            # away from might still exist somewhere (another backup, synced version history),
            # already having used nonce_counter values beyond what this (restored, lower-
            # generation) copy currently records. Fold in a large random jump here, once, so
            # this branch's future nonce_counter values don't overlap whatever the discarded
            # branch already used - not general-purpose randomization, just a patch at this
            # one detectable seam.
            manifest = self._read_manifest()
            jumped_counter = (manifest.get("nonce_counter", 0) + 1
                             + int.from_bytes(secrets.token_bytes(8), "big"))
            new_manifest = dict(manifest)
            new_manifest["nonce_counter"] = jumped_counter
            jump_cursor = self.db_conn.cursor()
            self._write_manifest(new_manifest, jump_cursor)
            self.db_conn.commit()

        new_info = _rollback_detector_info(
            format_version=self.params.format_version, kdf=self.params.kdf,
            luggage_id=self.params.luggage_id, name=os.path.basename(self.path),
            file_size_bytes=os.path.getsize(self.path), generation=current_generation)
        new_record = self.sign(_canonical_record_bytes(new_info))
        _write_local_state_atomic(_rollback_detector_path_for(self.params.luggage_id),
                                  {"info": new_info, "record": new_record})

    def __init__(self, path: str, passphrase: "Passphrase", legacy: bool = False,
                accept_rollback: bool = False, update_rollback_detector: bool = True):
        """Open a luggage for the given passphrase.
        :param path: path to the luggage file
        :param passphrase: master passphrasse for the luggage (utf8 string)
        :param legacy: DEPRECATED. Only needed once, for a Luggage created with
          cryptoluggage < 3.1.0 whose parameters are still pickled instead of JSON-encoded.
          The pickle is loaded through a RestrictedUnpickler (same allowlist used for secrets/
          tree tokens) and, on a successful open, the parameters are immediately rewritten as
          JSON so this flag is never needed again for that file. Passing legacy=True on an
          already-migrated (JSON) Luggage will raise. New code should not need this parameter.
        :param accept_rollback: format_version >= 2, luggage_id-bearing Luggages only (item
          16). If a possible rollback is detected (see PossibleRollbackDetected) and this is
          False (the default), the open raises. Pass True only once a human (or an
          equivalently informed caller) has explicitly confirmed an older generation is
          expected here - this then becomes the new locally-trusted baseline. Moot if
          update_rollback_detector is False.
        :param update_rollback_detector: format_version >= 2, luggage_id-bearing Luggages
          only. If False, skip the rollback detector's check-and-update entirely (no
          PossibleRollbackDetected can be raised, accept_rollback is moot, and nothing is
          written to the local record) - for callers that want to inspect it afterwards via
          check_rollback_detector() (a non-mutating, read-only primitive) without this open
          itself updating it, e.g. `cl info --check`, which is meant to stay read-only even
          when it asks for a passphrase.
        :raises FileNotFoundError: if path does not exist. Use Luggage.create_new() to create a new luggage.
        :raises PossibleRollbackDetected: see accept_rollback above.
        """
        if legacy:
            warnings.warn(
                "legacy=True is deprecated: it is only meant for a one-time migration of a "
                "Luggage created with cryptoluggage < 3.1.0. The file will be upgraded to the "
                "non-legacy format immediately upon a successful open, and legacy=True should "
                "not be needed again for it.", DeprecationWarning, stacklevel=2)

        self.path = path
        # Populated by _check_and_update_rollback_detector (format_version >= 2,
        # update_rollback_detector=True only) with the check as observed at open time, before
        # any self-heal write - see its docstring. None otherwise (format_version 1, no
        # luggage_id yet, or update_rollback_detector=False).
        self.rollback_check_at_open = None
        if not os.path.exists(self.path):
            raise FileNotFoundError(
                f"Luggage file {self.path} does not exist. Use Luggage.create_new() to create one.")

        try:
            self.db_conn, self.master_fernet, self.master_aead = self._open(
                passphrase=passphrase, legacy=legacy)
        except Exception as ex:
            # Any failure in _open - malformed params (as before), and now also a keyslot
            # trial-unwrap that no enrolled slot accepted, or an envelope/params inconsistency -
            # must still release the advisory file lock this instance took. Catching only one
            # specific exception type here used to leak the lock for every other failure, so
            # simply retrying an open after a wrong passphrase could then fail with a spurious
            # LuggageInUseError instead of a clean "wrong passphrase".
            self.close()
            raise ex

        try:
            # Ensure the secrets and the fs can be decrypted with the provided password
            _ = self.secrets
            _ = self.encrypted_fs
            if self.params.format_version >= 2:
                self._verify_manifest_matches_disk()
                if update_rollback_detector:
                    self._check_and_update_rollback_detector(accept_rollback=accept_rollback)
        except (BadPasswordOrCorruptedException, LuggageIntegrityError,
                PossibleRollbackDetected) as ex:
            self.close()
            raise ex

        # If opened in legacy mode, immediately save to upgrade to the new format
        if legacy:
            self._save_params(self.params, self.db_conn, db_cursor=None)
            print("The Luggage has been updated to use the non-legacy format. "
                  "You won't need to use the --legacy option again for this Luggage.")

    @classmethod
    def create_new(cls, path, passphrase: "Passphrase", format_version: int = None, kdf: str = None,
                   argon2_memory_cost_kib: int = None, argon2_time_cost: int = None,
                   argon2_parallelism: int = None, allow_pbkdf2: bool = False,
                   envelope: bool = True) -> "Luggage":
        """Create a new Luggage (encrypted DB) at target_path for the given master password.
        :param format_version: on-disk format to create. Defaults to
          LuggageParams.current_format_version - the strongest format this cryptoluggage
          version supports (currently 2: AES-256-GCM + authenticated manifest, see
          LuggageAEAD). Pass 1 explicitly if you specifically need the older format (e.g.
          interop with a much older cryptoluggage installation); there is no way to convert a
          format_version 1 Luggage back down from format_version 2 once created - see
          ROADMAP.md item 10 for the (one-way, opt-in) 1 -> 2 upgrade path instead.
        :param kdf: "pbkdf2" or "argon2id" (default, memory-hard - see LuggageParams.kdf).
          Independent of format_version. Creating a NEW Luggage with kdf="pbkdf2" is refused
          unless allow_pbkdf2=True is also passed - see allow_pbkdf2 below. Only affects
          creating a brand-new Luggage: simply opening an EXISTING pbkdf2 Luggage always keeps
          working, unaffected. (change_passphrase/upgrade_format now also default to this
          version's strongest kdf, same reasoning as here - not "preserve whatever this
          Luggage had before" - see their own docstrings; pass their own escape hatches if you
          need to keep an existing Luggage on pbkdf2 across a re-key/format upgrade.)
        :param argon2_memory_cost_kib: only used when kdf is "argon2id"; see LuggageParams.
        :param argon2_time_cost: only used when kdf is "argon2id"; see LuggageParams.
        :param argon2_parallelism: only used when kdf is "argon2id"; see LuggageParams.
        :param allow_pbkdf2: DEPRECATED escape hatch. Must be True for kdf="pbkdf2" to be
          accepted at all; has no effect for any other kdf. Argon2id resists offline
          brute-forcing far better than PBKDF2 (see LuggageParams.kdf) and is cheap enough on
          any regular PC/laptop that there is no longer a good reason to choose PBKDF2 for a
          new Luggage there. The one legitimate remaining reason is a genuinely
          memory-constrained device (Raspberry Pi, embedded, mobile) where Argon2id's default
          2 GiB memory cost isn't practical and tuning it down defeats its purpose - for that
          case, prefer passing smaller explicit argon2_memory_cost_kib/argon2_time_cost/
          argon2_parallelism values sized to the device over falling back to PBKDF2 entirely;
          reach for allow_pbkdf2=True only when that's not workable either. Emits a
          DeprecationWarning when used. Never required to OPEN, re-key, or upgrade-format an
          existing pbkdf2 Luggage - only to create a brand-new one.
        :param envelope: True (the default, for every Luggage created by cryptoluggage >=
          4.0.0) gives this Luggage a random, independent master key wrapped under one initial
          passphrase keyslot, instead of a master key derived straight from the passphrase -
          see KeyslotFactor. This is what later lets a hardware key or the TPM be enrolled as
          an additional, independent way of unlocking the same Luggage, and what makes a
          passphrase change a cheap per-slot rewrap instead of a full re-encryption. Same
          policy (and the same reasoning) as this version's format_version/kdf defaults: a new
          Luggage gets the strongest thing available, existing ones are never changed behind
          the user's back. Pass False for a Luggage that must stay readable by a cryptoluggage
          older than this one. Costs one extra row and no extra passphrase prompt; a brand-new
          Luggage has no content to re-encrypt, so unlike enable_envelope this is nearly free.
        :raises InvalidLuggageParamsError: if kdf="pbkdf2" is requested without
          allow_pbkdf2=True.
        :return: the newly created Luggage instance
        """
        if kdf == "pbkdf2":
            if not allow_pbkdf2:
                raise InvalidLuggageParamsError(
                    "Creating a new Luggage with kdf=\"pbkdf2\" is deprecated and refused by "
                    "default - Argon2id (the default) resists offline brute-forcing far "
                    "better and is cheap enough on any regular PC/laptop. If this is for a "
                    "genuinely memory-constrained device, prefer smaller explicit "
                    "argon2_memory_cost_kib/argon2_time_cost/argon2_parallelism values sized "
                    "to it instead of falling back to PBKDF2. If you specifically need "
                    "PBKDF2 anyway, pass allow_pbkdf2=True (this does not affect opening, "
                    "re-keying, or upgrading the format of an EXISTING pbkdf2 Luggage - only "
                    "creating a new one).")
            warnings.warn(
                "kdf=\"pbkdf2\" for a new Luggage is deprecated: Argon2id (the default) "
                "resists offline brute-forcing far better and is cheap enough on any regular "
                "PC/laptop. allow_pbkdf2=True continues to work for now, for a genuinely "
                "memory-constrained device where tuning down Argon2id isn't practical.",
                DeprecationWarning, stacklevel=2)

        # Pre-create the file with 0o600 so it is never briefly world/group-readable under the
        # process umask before sqlite3.connect() opens it. O_EXCL also refuses to overwrite an
        # existing file, atomically (no separate exists-check/create TOCTOU race).
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            raise FileExistsError(
                f"Luggage file {path} already exists. Refusing to overwrite it - delete it "
                f"manually first if you want to proceed.") from None

        conn = sqlite3.connect(path)
        c = conn.cursor()
        c.execute("PRAGMA secure_delete = ON")
        c.execute(r"CREATE TABLE token_store ("
                  r"    id INTEGER PRIMARY KEY, "
                  r"    token BLOB)")
        c.execute(r"CREATE UNIQUE INDEX index_token_store ON token_store (id)")

        # Parameters are public - no password
        luggage_params = LuggageParams(
            format_version=format_version, kdf=kdf,
            argon2_memory_cost_kib=argon2_memory_cost_kib, argon2_time_cost=argon2_time_cost,
            argon2_parallelism=argon2_parallelism,
            envelope_version=LuggageParams.current_envelope_version if envelope else None)
        if luggage_params.format_version >= 2:
            # A stable identity for the rollback anchor (item 16), independent of this
            # Luggage's file path. Self-generated as uuid4().hex, so it is guaranteed to
            # already match LuggageParams.luggage_id_pattern - no need to re-run it through
            # the constructor's validation.
            luggage_params.luggage_id = uuid.uuid4().hex
        cls._save_params(luggage_params, db_conn=conn, db_cursor=c)

        # root and secrets are encrypted. With an envelope, the master key is generated at
        # random here and never derived from the passphrase - the passphrase only derives the
        # KEK that wraps it, inside the initial keyslot written further below.
        master_key = (secrets.token_bytes(LuggageAEAD.key_length_bytes) if envelope else None)
        if luggage_params.format_version == 1:
            master_fernet = LuggageFernet(
                key=base64.urlsafe_b64encode(master_key) if envelope else
                LuggageFernet.key_from_password(password=passphrase, luggage_params=luggage_params))
            master_aead = None
        else:
            master_fernet = None
            master_aead = LuggageAEAD(
                key=master_key if envelope else
                LuggageAEAD.key_from_password(password=passphrase, luggage_params=luggage_params))

        empty_secrets = {}
        empty_root = model.Dir(name="__root__")
        if luggage_params.format_version >= 2:
            root_plaintext = json.dumps(_tree_to_jsonable(empty_root)).encode("utf-8")
            secrets_plaintext = json.dumps(empty_secrets).encode("utf-8")
        else:
            root_plaintext = pickle.dumps(empty_root)
            secrets_plaintext = pickle.dumps(empty_secrets)
        # For format_version >= 2, every single encrypt_binary call under this Luggage's key
        # - content rows and the manifest row's own re-encryption alike - draws the next
        # value from one shared, monotonically-increasing nonce_counter (see ROADMAP.md's
        # nonce-safety item), never a randomly-generated nonce. A fresh Luggage starts this
        # sequence at 1.
        nonce_counter = 0
        for db_id, plaintext in ((cls.root_folder_id, root_plaintext),
                                 (cls.secrets_id, secrets_plaintext)):
            nonce = None
            if luggage_params.format_version >= 2:
                nonce_counter += 1
                nonce = nonce_counter.to_bytes(12, "big")
            token = cls._crypto_encrypt(luggage_params.format_version, master_fernet, master_aead,
                                        db_id, plaintext, nonce=nonce)
            c.execute(r"INSERT INTO token_store (id, token) VALUES (?, ?)", (db_id, token))

        keyslots_digest = None
        if envelope:
            # The initial passphrase keyslot. Its label is encrypted under the brand-new master
            # key, so it draws from this same fresh local counter as every content row above -
            # not from any pre-existing counter value (see _new_keyslot's label_nonce).
            label_nonce = None
            if luggage_params.format_version >= 2:
                nonce_counter += 1
                label_nonce = nonce_counter.to_bytes(12, "big")
            slot = cls._new_keyslot(
                master_key=master_key, factor=PassphraseFactor(passphrase),
                luggage_id=luggage_params.luggage_id,
                format_version=luggage_params.format_version, label_nonce=label_nonce)
            raw_keyslots = json.dumps([slot]).encode("utf-8")
            keyslots_digest = cls._keyslots_digest_of(raw_keyslots)
            c.execute(r"INSERT INTO token_store (id, token) VALUES (?, ?)",
                      (cls.keyslots_id, raw_keyslots))

        if luggage_params.format_version >= 2:
            nonce_counter += 1
            manifest = {"generation": 0, "file_ids": [], "nonce_counter": nonce_counter}
            if keyslots_digest is not None:
                manifest["keyslots_digest"] = keyslots_digest
            manifest_token = cls._crypto_encrypt(
                luggage_params.format_version, master_fernet, master_aead, cls.manifest_id,
                json.dumps(manifest).encode("utf-8"),
                nonce=nonce_counter.to_bytes(12, "big"))
            c.execute(r"INSERT INTO token_store (id, token) VALUES (?, ?)",
                      (cls.manifest_id, manifest_token))

        conn.commit()
        conn.close()
        return Luggage(path=path, passphrase=passphrase)

    def change_passphrase(self, new_passphrase: "Passphrase", params: LuggageParams = None):
        """Change the luggage's master passphrase to new_passphrase.
        :param new_passphrase: the new master passphrase
        :param params: if not None, use these luggage parameters for the new passphrase -
          e.g. to explicitly keep the current kdf/argon2 settings instead of the default
          below, or to tune argon2 for a constrained device. Otherwise, a fresh salt is
          generated and this Luggage's kdf/argon2 settings are reset to
          LuggageParams.default_kdf and its own defaults - the strongest this cryptoluggage
          version currently defines - REGARDLESS of what kdf this Luggage used before (owner's
          request: a routine passphrase change should also try to bring an old/weaker kdf up
          to today's best, not silently preserve it forever). format_version is always
          preserved (never changed by this method, with or without params - see ROADMAP.md
          item 10 for the real v1->v2 migration path); passing params with a different
          format_version than the current one raises.
        """
        # Update the params and re-encrypt every token inside a single transaction, so that a
        # crash/interrupt between the two never leaves new params committed with old
        # ciphertext (or vice versa): either both land on disk, or neither does.
        if params is None:
            # format_version is pinned to the current one (this method never changes it - see
            # docstring); kdf/argon2_* are deliberately left unset so LuggageParams.__init__
            # resolves them to default_kdf/its own argon2 defaults - the library's current
            # strongest - rather than preserving whatever this Luggage used before.
            params = LuggageParams(format_version=self.params.format_version)
        elif params.format_version != self.params.format_version:
            raise InvalidLuggageParamsError(
                "change_passphrase cannot change format_version (migrating between formats "
                "is not yet supported here). Omit params, or pass one with the same "
                "format_version as the current Luggage, to re-key without changing format.")

        # luggage_id (item 16's rollback anchor identity) is always preserved across a
        # re-key, regardless of whether params was passed in explicitly - losing it would
        # silently break rollback-anchor continuity. Opportunistically assign a fresh one if
        # this format_version >= 2 Luggage never had one (predates item 16); force None for
        # format_version 1 (the anchor feature is v2-only).
        if params.format_version >= 2:
            params.luggage_id = self.params.luggage_id or params.luggage_id or uuid.uuid4().hex
        else:
            params.luggage_id = None

        # envelope_version is force-preserved for exactly the same reason as luggage_id, and
        # the consequence of not doing it is worse: an explicit params= argument that happened
        # to omit it would write a params row with no envelope marker while the keyslot row
        # stayed behind, and _open's consistency gate would then refuse the file forever -
        # data intact, but permanently unopenable. It is never this method's business to add or
        # remove an envelope (see enable_envelope for that), only to carry it through.
        params.envelope_version = self.params.envelope_version

        if self.envelope_active:
            self._rewrap_keyslot_for_new_passphrase(new_passphrase, params)
            return

        cursor = self.db_conn.cursor()
        self._save_params(luggage_params=params, db_conn=self.db_conn, db_cursor=cursor)

        old_format_version = self.params.format_version
        old_master_fernet, old_master_aead = self.master_fernet, self.master_aead
        # change_passphrase never changes format_version (enforced above), so this is also
        # params.format_version - captured under the OLD key/instance state, before anything
        # here is updated, since generation/file_ids need to survive the re-key unchanged.
        old_manifest = self._read_manifest() if old_format_version >= 2 else None
        if params.format_version == 1:
            new_master_fernet = LuggageFernet(
                key=LuggageFernet.key_from_password(password=new_passphrase, luggage_params=params))
            new_master_aead = None
        else:
            new_master_fernet = None
            new_master_aead = LuggageAEAD(
                key=LuggageAEAD.key_from_password(password=new_passphrase, luggage_params=params))

        # Re-encrypt all entries except for the params_id (stored in plain text) and the
        # manifest_id (handled separately below, once the final nonce_counter is known - see
        # ROADMAP.md's nonce-safety item). A fresh key means a fresh nonce_counter sequence,
        # starting at 1, exactly like create_new/upgrade_format do for their own fresh keys.
        nonce_counter = 0
        try:
            ids = [row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()]
            for token_id in ids:
                if token_id in (self.params_id, self.manifest_id):
                    continue

                # Load existing blob
                cur = self.db_conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
                row = cur.fetchone()
                if row is None:
                    continue
                old_blob = row[0]

                # Decrypt with the old key material
                try:
                    decrypted = self._crypto_decrypt(
                        old_format_version, old_master_fernet, old_master_aead, token_id, old_blob)
                except Exception as ex:
                    # If decryption fails, surface a clear error
                    raise BadPasswordOrCorruptedException(f"Failed to decrypt token id {token_id}: {ex}")

                # Encrypt with the new key material
                nonce = None
                if params.format_version >= 2:
                    nonce_counter += 1
                    nonce = nonce_counter.to_bytes(12, "big")
                new_blob = self._crypto_encrypt(
                    params.format_version, new_master_fernet, new_master_aead, token_id, decrypted,
                    nonce=nonce)

                # Update the token in the DB
                cursor.execute("UPDATE token_store SET token=? WHERE id=?", (new_blob, token_id))

            if params.format_version >= 2:
                nonce_counter += 1
                new_manifest = {"generation": old_manifest["generation"],
                                "file_ids": old_manifest["file_ids"],
                                "nonce_counter": nonce_counter}
                manifest_token = self._crypto_encrypt(
                    params.format_version, None, new_master_aead, self.manifest_id,
                    json.dumps(new_manifest).encode("utf-8"), nonce=nonce_counter.to_bytes(12, "big"))
                cursor.execute("UPDATE token_store SET token=? WHERE id=?",
                              (manifest_token, self.manifest_id))
        except Exception:
            # Nothing has been committed yet: roll back so the params write above is undone
            # too, leaving the luggage exactly as it was before this call.
            self.db_conn.rollback()
            raise

        # Commit all updates and switch to the new key material
        self.db_conn.commit()
        self.params = params
        self.master_fernet = new_master_fernet
        self.master_aead = new_master_aead

        if new_master_aead is not None:
            # Rewrite the rollback detector's local record (item 16) under the new
            # passphrase-derived key right away, rather than waiting for the next open -
            # otherwise it would be left validating against a now-stale key until then. The
            # generation itself didn't change (this was a re-key, not a mutation), so this is
            # always a same-generation rewrite, never a rollback (accept_rollback is
            # irrelevant here, but passed anyway for defense in depth).
            self._check_and_update_rollback_detector(accept_rollback=True)

    def upgrade_format(self, passphrase: "Passphrase", new_format_version: int = 2,
                       kdf: str = None, argon2_memory_cost_kib: int = None,
                       argon2_time_cost: int = None, argon2_parallelism: int = None,
                       allow_pbkdf2: bool = False):
        """Upgrade this Luggage's on-disk format in place, keeping the same passphrase.

        This is the only supported way an existing Luggage's on-disk format changes - it
        never happens as a side effect of open(), change_passphrase(), or any read. Only
        format_version 1 -> 2 is currently supported (see ROADMAP.md item 10). Re-encrypts
        every row under the new format (AES-256-GCM + AAD instead of Fernet, JSON instead of
        pickle for the secrets dict and filesystem tree - see items 7/9), and adds the
        authenticated manifest row (item 6/7) that format_version 1 never had. Wrapped in a
        single sqlite transaction with rollback on any failure, so a crash/interrupt midway
        leaves the original format_version 1 file completely intact.

        :param passphrase: this Luggage's current (unchanged) passphrase. Re-deriving the old
          key material from it here - rather than trusting self.master_fernet from whenever
          this Luggage was opened - means a wrong/mistyped passphrase fails cleanly with
          BadPasswordOrCorruptedException on the first row, before anything is written (the
          whole operation is one transaction), instead of silently upgrading under the wrong
          key. Unlike change_passphrase's new_passphrase, no double-entry confirmation is
          needed here: a wrong value simply aborts safely and can be retried, it never risks
          locking the Luggage under a passphrase the user didn't intend.
        :param new_format_version: target format_version. Only 2 is currently accepted, and
          only when this Luggage is currently at format_version 1.
        :param kdf, argon2_memory_cost_kib, argon2_time_cost, argon2_parallelism: same meaning
          as in LuggageParams/create_new for the upgraded Luggage; default (kdf=None) to
          LuggageParams.default_kdf and its own argon2 defaults - the strongest this
          cryptoluggage version currently defines - REGARDLESS of this Luggage's current kdf
          (owner's request: an explicit format upgrade is also an opportunity to bring an
          old/weaker kdf up to today's best, same reasoning as change_passphrase). Pass
          kdf="pbkdf2" explicitly (this raises unless allow_pbkdf2=True is also passed - see
          Luggage.create_new) to keep the current kdf/settings instead. A fresh salt is
          always generated.
        :param allow_pbkdf2: same escape hatch as Luggage.create_new - must be True for
          kdf="pbkdf2" to be accepted at all. Emits a DeprecationWarning when used.
        :raises InvalidLuggageParamsError: if this Luggage is not at format_version 1,
          new_format_version is not a supported upgrade target, or kdf="pbkdf2" is requested
          without allow_pbkdf2=True.
        :raises BadPasswordOrCorruptedException: if passphrase does not match this Luggage.
        """
        if self.params.format_version != 1:
            raise InvalidLuggageParamsError(
                f"upgrade_format only supports migrating from format_version 1; this Luggage "
                f"is already at format_version {self.params.format_version}.")
        if (new_format_version not in LuggageParams.supported_format_versions
                or new_format_version <= self.params.format_version):
            raise InvalidLuggageParamsError(
                f"Unsupported upgrade target format_version {new_format_version!r}. Currently "
                f"only upgrading format_version 1 -> 2 is supported.")
        if kdf == "pbkdf2":
            if not allow_pbkdf2:
                raise InvalidLuggageParamsError(
                    "upgrade_format with kdf=\"pbkdf2\" is deprecated and refused by default - "
                    "same reasoning as Luggage.create_new. Pass allow_pbkdf2=True if you "
                    "specifically need to keep PBKDF2 through this upgrade (this does not "
                    "affect the Luggage's format_version 1 -> 2 upgrade itself, only its kdf).")
            warnings.warn(
                "kdf=\"pbkdf2\" via upgrade_format is deprecated: same reasoning as "
                "Luggage.create_new. allow_pbkdf2=True continues to work for now.",
                DeprecationWarning, stacklevel=2)

        new_params = LuggageParams(
            format_version=new_format_version, kdf=kdf,
            argon2_memory_cost_kib=argon2_memory_cost_kib, argon2_time_cost=argon2_time_cost,
            argon2_parallelism=argon2_parallelism,
            # Carried through untouched, exactly like change_passphrase does: a format upgrade
            # is not the place to add or remove an envelope.
            envelope_version=self.params.envelope_version)
        if new_format_version >= 2:
            # format_version 1 never had a luggage_id (item 16's rollback anchor identity) -
            # assign a fresh one now, self-generated so it's guaranteed to already match
            # LuggageParams.luggage_id_pattern.
            new_params.luggage_id = uuid.uuid4().hex

        if self.envelope_active:
            # An envelope Luggage's master key is random and lives wrapped in the keyslots, so
            # it survives a format upgrade unchanged - and so do the wraps themselves, whose
            # AAD deliberately excludes format_version precisely so that upgrading never means
            # "re-enroll every hardware keyslot whose device isn't plugged in right now". Only
            # the labels, whose AAD does include format_version (like every other
            # master-key-encrypted value), are rewritten below.
            #
            # The passphrase is still verified here, before anything is written, exactly as in
            # the non-envelope path - by unwrapping a keyslot with it rather than by deriving a
            # key from it.
            keyslots = self._read_keyslots()
            master_key, _ = self._master_key_from_keyslots(
                slots=keyslots, factor=PassphraseFactor(passphrase),
                luggage_id=self.params.luggage_id)
            old_master_fernet = LuggageFernet(key=base64.urlsafe_b64encode(master_key))
            new_master_aead = LuggageAEAD(key=master_key)
        else:
            keyslots = None
            old_master_fernet = LuggageFernet(key=LuggageFernet.key_from_password(
                password=passphrase, luggage_params=self.params))
            new_master_aead = LuggageAEAD(key=LuggageAEAD.key_from_password(
                password=passphrase, luggage_params=new_params))

        cursor = self.db_conn.cursor()
        self._save_params(luggage_params=new_params, db_conn=self.db_conn, db_cursor=cursor)

        try:
            # Fresh format, fresh key - the nonce_counter sequence starts at 1 here, exactly
            # as create_new does for a brand-new v2 Luggage (see ROADMAP.md's nonce-safety
            # item). Every encrypt_binary call under new_master_aead below - one per
            # surviving content row, plus one more for the manifest row's own encryption -
            # draws the next value from this local counter.
            nonce_counter = 0
            ids = [row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()]
            for token_id in ids:
                if token_id in (self.params_id, self.keyslots_id):
                    continue

                cur = self.db_conn.cursor()
                cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
                row = cur.fetchone()
                if row is None:
                    continue
                old_blob = row[0]

                try:
                    decrypted = self._crypto_decrypt(
                        1, old_master_fernet, None, token_id, old_blob)
                except Exception as ex:
                    raise BadPasswordOrCorruptedException(
                        f"Failed to decrypt token id {token_id} - is the passphrase correct? "
                        f"({ex})")

                role = self._role_for_id(token_id)
                if role == "secrets":
                    # format_version 1 stored this pickled; re-serialize as JSON (item 9).
                    secrets_dict = restricted_loads(decrypted)
                    if not isinstance(secrets_dict, dict):
                        raise BadPasswordOrCorruptedException(
                            f"Loaded secrets (id {token_id}) is not a dict")
                    plaintext = json.dumps(secrets_dict).encode("utf-8")
                elif role == "root":
                    root_obj = restricted_loads(decrypted)
                    if not isinstance(root_obj, model.Dir):
                        raise BadPasswordOrCorruptedException(
                            f"Loaded root (id {token_id}) is not a Dir")
                    plaintext = json.dumps(_tree_to_jsonable(root_obj)).encode("utf-8")
                else:
                    # File content rows are stored as raw bytes in every format - copy as-is.
                    plaintext = decrypted

                nonce_counter += 1
                new_blob = self._crypto_encrypt(
                    new_format_version, None, new_master_aead, token_id, plaintext,
                    nonce=nonce_counter.to_bytes(12, "big"))
                cursor.execute("UPDATE token_store SET token=? WHERE id=?", (new_blob, token_id))

            keyslots_digest = None
            if keyslots is not None:
                # Only the labels are re-encrypted (their AAD carries format_version); every
                # wrapped_key, and therefore every enrolled factor, is carried over verbatim.
                # Their nonces come from this same fresh local counter as the content rows -
                # the key is the same one as before, but this whole file is moving to a new
                # cipher whose nonce space starts here.
                new_keyslots = []
                for slot in keyslots:
                    label = self._label_aead(master_key).decrypt_binary(
                        base64.b64decode(slot["label"], validate=True),
                        aad=_keyslot_label_aad(self.params.luggage_id, slot["slot_id"],
                                              self.params.format_version))
                    nonce_counter += 1
                    new_slot = dict(slot)
                    new_slot["label"] = base64.b64encode(
                        self._label_aead(master_key).encrypt_binary(
                            label,
                            aad=_keyslot_label_aad(new_params.luggage_id, slot["slot_id"],
                                                  new_format_version),
                            nonce=nonce_counter.to_bytes(12, "big"))).decode("utf-8")
                    # The wrap AAD binds the luggage_id too, and format_version 1 never had
                    # one - so a v1 Luggage's slots must be rewrapped under the newly assigned
                    # luggage_id. Cheap and lossless: it only re-encrypts the master key this
                    # method already holds, under each slot's existing KEK.
                    if self.params.luggage_id != new_params.luggage_id:
                        kek = PassphraseFactor(passphrase).kek(
                            new_params.luggage_id, slot.get("params", {}))
                        candidate = self._unwrap_master_key(
                            slot, kek, self.params.luggage_id)
                        if candidate is None:
                            raise KeyslotError(
                                f"Cannot upgrade the format of this Luggage: keyslot "
                                f"{slot.get('slot_id')!r} is of a type ({slot.get('type')!r}) "
                                f"whose factor is not available here, and its wrap is bound to "
                                f"a luggage_id this upgrade must assign. Unlock with that "
                                f"factor, or revoke that keyslot first.")
                        new_slot["wrapped_key"] = self._wrap_master_key(
                            master_key, kek, new_params.luggage_id, slot["slot_id"],
                            slot["type"])
                    new_keyslots.append(new_slot)
                raw_keyslots = json.dumps(new_keyslots).encode("utf-8")
                keyslots_digest = self._keyslots_digest_of(raw_keyslots)
                cursor.execute("INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                              (self.keyslots_id, raw_keyslots))

            # format_version >= 2 needs an authenticated manifest row that format_version 1
            # never had.
            nonce_counter += 1
            file_ids = sorted(set(ids) - {self.params_id, self.keyslots_id, self.secrets_id,
                                          self.root_folder_id})
            new_manifest = {"generation": 0, "file_ids": file_ids,
                            "nonce_counter": nonce_counter}
            if keyslots_digest is not None:
                new_manifest["keyslots_digest"] = keyslots_digest
            manifest_token = self._crypto_encrypt(
                new_format_version, None, new_master_aead, self.manifest_id,
                json.dumps(new_manifest).encode("utf-8"),
                nonce=nonce_counter.to_bytes(12, "big"))
            cursor.execute("INSERT INTO token_store (id, token) VALUES (?, ?)",
                           (self.manifest_id, manifest_token))
        except Exception:
            # Nothing has been committed yet: roll back so the params write above is undone
            # too, leaving the original format_version 1 Luggage exactly as it was.
            self.db_conn.rollback()
            raise

        self.db_conn.commit()
        self.params = new_params
        self.master_fernet = None
        self.master_aead = new_master_aead
        if keyslots is not None:
            self._keyslots_digest = keyslots_digest

        # Record the initial rollback-detector state (item 16) for this newly-assigned
        # luggage_id, right away rather than waiting for the next open.
        self._check_and_update_rollback_detector(accept_rollback=True)

    def backup(self, dest_path: str, overwrite: bool = False):
        """Write a consistent copy of this Luggage's on-disk database to dest_path.

        Uses sqlite3's own online backup API (Connection.backup()) rather than a raw file
        copy (e.g. shutil.copy2): a byte-level copy of a database file that is open - even by
        this same process, even between commands, with no pending write - is not guaranteed
        consistent (it could land mid-write, on a torn page, if anything touches the file
        during the copy). The backup API is built specifically to produce a correct,
        point-in-time-consistent snapshot of a live connection.

        :param overwrite: if False (the default), refuse to overwrite an existing file at
          dest_path.
        :raises OverwriteRefuseError: if dest_path already exists and overwrite is False.
        """
        if not overwrite and os.path.exists(dest_path):
            raise OverwriteRefuseError(os.path.basename(dest_path), dest_path)
        try:
            os.remove(dest_path)
        except FileNotFoundError:
            pass
        # Pre-create with 0o600 for the same reason create_new does: never briefly world/
        # group-readable under the process umask before sqlite3.connect() opens it.
        os.close(os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        dest_conn = sqlite3.connect(dest_path)
        try:
            self.db_conn.backup(dest_conn)
        finally:
            dest_conn.close()

    @classmethod
    def inspect(cls, path: str) -> dict:
        """Return publicly-visible information about the Luggage at path, without needing
        (or asking for) a passphrase - everything here comes from the plaintext parameters
        row (id=-1, "Parameters are public - no password" - see create_new) and the raw
        structure of the sqlite token_store table, never from anything encrypted. Safe to
        call on an untrusted or corrupted file: never unpickles anything, even to recognize
        a legacy (pre-3.1.0) file - that's inferred only from the params row failing to
        parse as JSON (LuggageParams.loads(..., legacy=False)'s own error already explains
        this possibility), without ever attempting to unpickle it.

        :return: a dict, always containing "name" (the file's base name, not its full path -
          this is public information about the Luggage itself, not about where it happens to
          be stored on this particular machine), "file_size_bytes", and "sha256" (hex digest
          of the whole file's bytes - a fingerprint useful for comparing copies without
          opening either one). If the file could not even be read as a token_store database,
          adds "error" (str) and stops there. Otherwise adds "file_row_count" (how many
          files are stored - not their names, sizes, or contents). If the params row is
          missing, or present but doesn't parse/validate, adds "params_error" (str) and
          stops there. Also adds "reclaimable_bytes" (how much space `cl compact` would give
          back - see reclaimable_bytes_of) alongside "file_row_count".
          Otherwise adds "format_version", "kdf", and (kdf == "argon2id" only)
          "argon2_memory_cost_kib"/"argon2_time_cost"/"argon2_parallelism", plus (format_version
          >= 2 only) "luggage_id" (may be None on a v2 file predating item 16) and
          "rollback_record_present" - whether THIS machine has any local rollback-detector
          record for this luggage_id at all (False if luggage_id is None). Needs no
          passphrase (just a local file-existence check - see _rollback_detector_path_for)
          and says nothing about whether that record still verifies, or what it would report;
          see Luggage.check_rollback_detector() for that.
        :raises FileNotFoundError: if path does not exist.
        """
        if not os.path.exists(path):
            raise FileNotFoundError(f"Luggage file {path} does not exist.")

        hasher = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                hasher.update(chunk)

        info = {"name": os.path.basename(path), "file_size_bytes": os.path.getsize(path),
               "sha256": hasher.hexdigest()}
        conn = sqlite3.connect(path)
        try:
            cursor = conn.cursor()
            try:
                row_ids = sorted(row[0] for row in
                                 cursor.execute("SELECT id FROM token_store").fetchall())
            except sqlite3.DatabaseError as ex:
                info["error"] = f"Could not read this file as a cryptoluggage database: {ex}"
                return info
            info["row_ids"] = row_ids
            info["file_row_count"] = sum(1 for i in row_ids if i >= 0)
            # How much `cl compact` would give back. Two pragmas over the sqlite header and
            # freelist bookkeeping - nothing encrypted, hence no passphrase needed, same as
            # every other field here. See reclaimable_bytes_of.
            info["reclaimable_bytes"] = cls.reclaimable_bytes_of(conn)

            cursor.execute("SELECT token FROM token_store WHERE id=?", (cls.params_id,))
            row = cursor.fetchone()
            if row is None:
                info["params_error"] = ("No parameters entry found - not a valid "
                                        "cryptoluggage file.")
                return info

            try:
                params = LuggageParams.loads(row[0], legacy=False)
            except InvalidLuggageParamsError as ex:
                info["params_error"] = str(ex)
                return info

            info["format_version"] = params.format_version
            info["kdf"] = params.kdf
            # Envelope encryption: whether this Luggage's master key is wrapped in keyslots,
            # and how many there are. The count comes from the plaintext keyslot row's
            # structure (which has to be plaintext - see Luggage.keyslots_id); nothing
            # identifying any key or device is ever stored there, or shown here.
            info["envelope_version"] = params.envelope_version
            if params.envelope_version is not None:
                try:
                    info["keyslot_count"] = len(
                        cls._parse_keyslots(cls._read_keyslots_raw_from(conn)))
                except LuggageIntegrityError as ex:
                    info["keyslot_error"] = str(ex)
            if params.kdf == "argon2id":
                info["argon2_memory_cost_kib"] = params.argon2_memory_cost_kib
                info["argon2_time_cost"] = params.argon2_time_cost
                info["argon2_parallelism"] = params.argon2_parallelism
            if params.format_version >= 2:
                info["luggage_id"] = params.luggage_id
                info["rollback_record_present"] = (
                    params.luggage_id is not None
                    and os.path.exists(_rollback_detector_path_for(params.luggage_id)))
            return info
        finally:
            conn.close()

    def check(self) -> dict:
        """Decrypt and validate every entry in this Luggage, without modifying anything.

        :return: {"format_version": int, "checked_rows": int, "manifest_verified": bool}
        :raises BadPasswordOrCorruptedException: if any row fails to decrypt or parse.
        :raises LuggageIntegrityError: format_version >= 2 only - if the manifest doesn't
          match the on-disk rows (a row was deleted, injected, or swapped).

        format_version >= 2 gets a full guarantee via the authenticated manifest (detects
        any deleted/injected/swapped row, even ones nothing else currently reads).
        format_version 1 has no manifest, so this is a best-effort check: every row that
        exists is decrypted and validated, but a row having been deleted outright cannot be
        detected (there is nothing on disk to compare against).
        """
        # For format_version >= 2, verify the manifest BEFORE attempting to decrypt
        # anything - same order Luggage.__init__ uses. This way an injected/unexpected row
        # id is caught cleanly as LuggageIntegrityError (a set-of-ids mismatch), instead of
        # falling through to a decrypt attempt on ciphertext that was never meant to exist
        # and surfacing as a misleading BadPasswordOrCorruptedException.
        manifest_verified = self.params.format_version >= 2
        if manifest_verified:
            self._verify_manifest_matches_disk()

        cursor = self.db_conn.cursor()
        ids = [row[0] for row in cursor.execute("SELECT id FROM token_store").fetchall()]
        checked = 0
        for token_id in ids:
            # The params row is plaintext by design; so is the keyslot row's structure - its
            # own encrypted fields are validated separately below, and its integrity is already
            # covered by the manifest digest checked above.
            if token_id in (self.params_id, self.keyslots_id):
                continue
            cur = self.db_conn.cursor()
            cur.execute("SELECT token FROM token_store WHERE id=?", (token_id,))
            row = cur.fetchone()
            if row is None:
                continue

            try:
                decrypted = self.decrypt_row(token_id, row[0])
            except Exception as ex:
                raise BadPasswordOrCorruptedException(
                    f"Failed to decrypt token id {token_id} during check: {ex}")

            role = self._role_for_id(token_id)
            try:
                if role == "secrets":
                    if self.params.format_version >= 2:
                        secrets_dict = json.loads(decrypted)
                    else:
                        secrets_dict = restricted_loads(decrypted)
                    if not isinstance(secrets_dict, dict):
                        raise BadPasswordOrCorruptedException(
                            f"Secrets row (id {token_id}) is not a dict")
                elif role == "root":
                    if self.params.format_version >= 2:
                        root_obj = _tree_from_jsonable(json.loads(decrypted))
                    else:
                        root_obj = restricted_loads(decrypted)
                    if not isinstance(root_obj, model.Dir):
                        raise BadPasswordOrCorruptedException(
                            f"Root row (id {token_id}) is not a Dir")
                elif role == "manifest":
                    json.loads(decrypted)
                # File rows (role == "file") are raw bytes in every format - successful
                # decryption is the only check needed.
            except BadPasswordOrCorruptedException:
                raise
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError,
                    pickle.UnpicklingError, EOFError, AttributeError) as ex:
                raise BadPasswordOrCorruptedException(
                    f"Could not parse token id {token_id} (role {role!r}) during check: "
                    f"{ex}") from ex
            checked += 1

        # Envelope Luggages: every enrolled keyslot must still unwrap to THIS Luggage's actual
        # master key (a slot that no longer does is a way in that silently stopped working),
        # and its label must still decrypt. The wrapped key is checked without needing any
        # factor at all - we already hold the master key, so we only have to confirm the stored
        # ciphertext is a wrap OF IT, which is what re-wrapping and comparing tags cannot do
        # but decrypting the label plus a constant-time key comparison in
        # find_keyslot_for_factor can. Here, only the label (master-key-encrypted) is
        # verifiable without the slot's own factor - a passphrase slot's wrap can only be
        # opened by someone who knows that passphrase, by design.
        keyslot_count = None
        if self.envelope_active:
            slots = self._read_keyslots()
            keyslot_count = len(slots)
            for slot in slots:
                try:
                    self._decrypt_keyslot_label(slot)
                except (BadPasswordOrCorruptedException, KeyError, TypeError, ValueError,
                        binascii.Error, json.JSONDecodeError) as ex:
                    raise LuggageIntegrityError(
                        f"Keyslot {slot.get('slot_id')!r} has an unreadable label: {ex}. The "
                        f"keyslot row may have been tampered with.") from ex

        return {"format_version": self.params.format_version, "checked_rows": checked,
                "manifest_verified": manifest_verified,
                "envelope_version": self.params.envelope_version,
                "keyslot_count": keyslot_count}

    def _raw_master_key_bytes(self) -> bytes:
        """Return this Luggage's raw master key bytes, independent of which cipher
        (Fernet/AEAD) format_version wraps it in. Used by format-version-agnostic features
        (the signing primitive's signing_key, which the rollback detector also signs its
        records with) to derive their own domain-separated sub-keys via HKDF, regardless of
        format_version."""
        if self.master_aead is not None:
            return self.master_aead.key
        return self.master_fernet.raw_key

    def sign(self, message: "Passphrase", prev_signature: dict = None,
             timestamp: str = None) -> dict:
        """Authenticate arbitrary bytes using a key derived from this Luggage's master
        secret, chained to prev_signature so a sequence of signatures is tamper-evident and
        order-preserving ("these data were touched by a luggage with this hash"). Stateless
        with respect to chain position: this Luggage never remembers it - the caller is
        responsible for keeping track of, and passing back in, prev_signature. (format_version
        >= 2 only: a small amount of local, per-device state - a device id and an operation
        counter, see _next_local_signing_nonce - IS persisted, purely for nonce-safety, not
        for chaining; format_version 1 has none.)

        This is a symmetric authentication primitive (a keyed MAC via AES-256-GCM, reusing
        LuggageAEAD), not a non-repudiable signature: anyone who can verify a record (i.e.
        has this Luggage's passphrase) could equally have forged it. Works for
        format_version 1 and 2 Luggages alike.

        :param message: the bytes (or str, encoded as UTF-8) to authenticate.
        :param prev_signature: the record previously returned by sign() to chain onto, or
          None to start a new chain (this becomes the first record in it).
        :param timestamp: ISO-8601 string to embed and authenticate. Defaults to the current
          UTC time if not given.
        :return: a JSON-serializable dict: {"version", "luggage_id", "timestamp",
          "prev_record_hash", "message_hash", "tag"}. "prev_record_hash" and "message_hash"
          are informational/display only - re-derived independently by verify_signature, not
          trusted from the record itself.
        """
        message = message.encode("utf-8") if isinstance(message, str) else bytes(message)
        if timestamp is None:
            timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

        prev_hash = (_record_hash(prev_signature) if prev_signature is not None
                     else _SIGNATURE_GENESIS_HASH)
        aad = _signature_aad(self.params.luggage_id, timestamp, prev_hash, message)
        signature_key = _derive_signature_key(self._raw_master_key_bytes())
        # format_version >= 2 (has a luggage_id): a local, per-device nonce, never repeating
        # and never randomly generated (see _next_local_signing_nonce). format_version 1 (no
        # luggage_id to key that local state by) keeps the original random-nonce construction.
        nonce = (_next_local_signing_nonce(self.params.luggage_id)
                if self.params.luggage_id is not None else None)
        tag = LuggageAEAD(key=signature_key).encrypt_binary(b"", aad=aad, nonce=nonce)

        return {
            "version": _SIGNATURE_VERSION,
            "luggage_id": self.params.luggage_id,
            "timestamp": timestamp,
            "prev_record_hash": prev_hash.hex(),
            "message_hash": hashlib.sha256(message).hexdigest(),
            "tag": tag.hex(),
        }

    def verify_signature(self, message: "Passphrase", record: dict,
                         prev_signature: dict = None) -> bool:
        """Verify a record produced by sign(). Returns True/False (rather than raising) -
        unlike decrypt_row, this isn't on this Luggage's own critical open-time path, and
        callers checking a signature typically want a plain boolean.

        Only the fields independently re-derived here (from message, prev_signature, and
        this Luggage's own master secret/luggage_id) participate in the decision - record's
        own "message_hash"/"prev_record_hash" text fields are never trusted as verification
        inputs, only its "timestamp" (itself part of what was authenticated - a tampered
        timestamp simply fails to verify) and "tag".

        :param message: the same bytes (or str) originally passed to sign().
        :param record: the record returned by sign().
        :param prev_signature: the same prev_signature value (or None) originally passed to
          the sign() call that produced record - required to confirm chain linkage, not just
          the record's own standalone authenticity.
        """
        try:
            message = message.encode("utf-8") if isinstance(message, str) else bytes(message)
            prev_hash = (_record_hash(prev_signature) if prev_signature is not None
                         else _SIGNATURE_GENESIS_HASH)
            aad = _signature_aad(self.params.luggage_id, record["timestamp"], prev_hash, message)
            signature_key = _derive_signature_key(self._raw_master_key_bytes())
            LuggageAEAD(key=signature_key).decrypt_binary(bytes.fromhex(record["tag"]), aad=aad)
            return True
        except Exception:
            return False

    @property
    def secrets(self):
        try:
            return self._secrets
        except AttributeError:
            return SecretsDict.read_from_db(self)

    @property
    def encrypted_fs(self):
        """Get the encrypted file system's root node
        (reading it if not currently present)
        """
        try:
            return self._encrypted_fs
        except AttributeError:
            self._encrypted_fs = EncryptedFS(luggage=self)
            return self._encrypted_fs

    def _open(self, passphrase: "Passphrase", legacy: bool = False):
        """Open the database, read the parameters and store the master fernet.
        :param passphrase: master passphrasse for the luggage (utf8 string)
        :param legacy: if True, the Luggage parameters are open using pickle instead of json (unsafe for tampered
          Luggages, but needed for Luggages created with cryptoluggage < 3.1.0).
        :return: (conn, master_fernet, master_aead) - conn is the database connection;
          exactly one of master_fernet (format_version 1) / master_aead (format_version >= 2)
          is not None, matching self.params.format_version.
        """
        assert not hasattr(self, "lock")
        self.lock = portalocker.Lock(filename=self.path, mode="r")
        try:
            self.lock.acquire(timeout=0.1)
        except portalocker.AlreadyLocked as ex:
            raise LuggageInUseError(
                f"Luggage file {self.path} is already in use by another process.") from ex
        conn = sqlite3.connect(self.path)
        c = conn.cursor()
        c.execute("PRAGMA secure_delete = ON")

        # Load public params
        for params_dumps, in c.execute(r"SELECT token FROM token_store"
                                       f" WHERE id={self.params_id:d}"):
            self.params = LuggageParams.loads(params_dumps, legacy=legacy)
            break
        else:
            raise ValueError(f"Could not find parameter entry id {self.params_id}. "
                             f"The luggage file may be corrupted.")

        # Envelope Luggages (see KeyslotFactor): the master key is NOT derived from the
        # passphrase - it is a random key unwrapped from whichever enrolled keyslot the
        # passphrase happens to open. The params row's own KDF fields derive nothing here; each
        # keyslot carries its own.
        keyslots_row_present = conn.cursor().execute(
            "SELECT 1 FROM token_store WHERE id=?", (self.keyslots_id,)).fetchone() is not None
        self._keyslots_digest = None
        self._unlocked_slot_id = None
        if self.params.envelope_version is not None:
            raw_keyslots = self._read_keyslots_raw_from(conn)
            self._keyslots_digest = self._keyslots_digest_of(raw_keyslots)
            master_key, self._unlocked_slot_id = self._master_key_from_keyslots(
                slots=self._parse_keyslots(raw_keyslots),
                factor=PassphraseFactor(passphrase), luggage_id=self.params.luggage_id)
        elif keyslots_row_present:
            # The two must never disagree: a keyslot row with no envelope_version in the params
            # means the params row was rewritten (or swapped) without it, which would otherwise
            # silently re-derive the master key from the passphrase and fail to decrypt
            # anything, with no indication of why. This is also the state change_passphrase's
            # force-preservation of envelope_version exists to make unreachable.
            raise LuggageIntegrityError(
                "This Luggage has a keyslot row but its parameters do not declare envelope "
                "encryption. Its parameters row may have been replaced or tampered with - "
                "refusing to open. The contents are intact: restore a backup of the file, or "
                "of its parameters row.")
        else:
            master_key = None

        # Make the master crypto object matching this Luggage's format_version
        if self.params.format_version == 1:
            key = (base64.urlsafe_b64encode(master_key) if master_key is not None
                   else LuggageFernet.key_from_password(
                       password=passphrase, luggage_params=self.params))
            master_fernet = LuggageFernet(key=key)
            master_aead = None
        else:
            master_fernet = None
            master_aead = LuggageAEAD(
                key=master_key if master_key is not None else LuggageAEAD.key_from_password(
                    password=passphrase, luggage_params=self.params))
        return conn, master_fernet, master_aead

    @classmethod
    def _save_params(cls,
                     luggage_params: LuggageParams,
                     db_conn: sqlite3.Connection,
                     db_cursor: sqlite3.Cursor = None):
        """Save the Luggage parameters to the database. If db_cursor is not None, data are not commited.
        Otherwise, db_conn is used to obtain a cursor and the changes are committed."""
        commit = False
        if db_cursor is None:
            commit = True
            db_cursor = db_conn.cursor()

        db_cursor.execute(r"INSERT OR REPLACE INTO token_store (id, token) VALUES (?, ?)",
                          (cls.params_id, luggage_params.dumps()))
        if commit:
            db_conn.commit()

    def close(self):
        if hasattr(self, "db_conn"):
            self.db_conn and self.db_conn.close()
        self.db_conn, self.master_fernet, self.master_aead = None, None, None
        if hasattr(self, "lock"):
            self.lock.release()
            del self.lock

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def __del__(self):
        self.close()

    def __len__(self):
        """
        :return: the number of tokens stored in the store
        """
        for x, in self.db_conn.cursor().execute("SELECT COUNT(*) from token_store"):
            return x
        else:
            raise BadPasswordOrCorruptedException()


class RestrictedUnpickler(pickle.Unpickler):
    """Only allow loading of specific safe classes. This should prevent code execution even if the 
    passphrase or key are compromised."""
    allowed_classes = {
        "SecretsDict": "cryptoluggage.luggage",
        "LuggageParams": "cryptoluggage.luggage",
        "Dir": "cryptoluggage.model",
        "File": "cryptoluggage.model",
        "dict": "builtins",
        "list": "builtins",
        "str": "builtins",
        "int": "builtins",
        "float": "builtins",
        "set": "builtins",
        "tuple": "builtins",
        "SortedDict": "sortedcontainers.sorteddict",
    }

    def find_class(self, module, name):
        if name in self.allowed_classes and module == self.allowed_classes[name]:
            # Only allow explicitly whitelisted classes
            if module == 'cryptoluggage.luggage' and name == 'SecretsDict':
                return SecretsDict
            if module == 'cryptoluggage.luggage' and name == 'LuggageParams':
                return LuggageParams
            if module == 'cryptoluggage.model' and name == 'Dir':
                return model.Dir
            if module == 'cryptoluggage.model' and name == 'File':
                return model.File
            # Builtins
            return super().find_class(module, name)
        raise pickle.UnpicklingError(
            f"WARNING! Found '{module}.{name}' when unpickling. This could mean that "
            f"your passphrase was compromised and an attacker tampered with your Luggage.")


def restricted_loads(data):
    """Helper to load pickles with restricted classes."""
    return RestrictedUnpickler(io.BytesIO(data)).load()
