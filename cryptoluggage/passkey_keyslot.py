#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The passkey keyslot: a WebAuthn credential used through the BROWSER (`cl gui`), via the `prf` extension.

How it works. The page (cryptoluggage/webui/passkey.js) creates a credential for the relying party `localhost`
(`navigator.credentials.create`) and, to unlock, asks the authenticator for the PRF of a per-slot random salt
(`navigator.credentials.get` with `extensions.prf.eval.first = salt`). The browser hands the page 32 bytes; the page
sends them to the local server (loopback only); the server derives the key-encryption key from them with HKDF and
wraps / unwraps the master key like any other factor. Nothing here talks to an authenticator: that is the
browser's job. The one exception is PasskeyDeviceFactor below (an optional CLI path for a credential that lives on a
roaming security key).

Public part of a slot. Opening a Luggage needs the credential id and the salt BEFORE anything is unlocked, so they
live in the slot's wrapped_key, which for this type is a small JSON container (the same convention as the TPM's
container, recognised by its "t" member):

    {"t": "passkey", "v": 1, "cred": <base64 credential id>, "salt": <base64, 32 bytes>, "uv": <bool>, "ct": <base64>}

`ct` is the usual AES-GCM token of the master key under the KEK. cred and salt are bound to the KEK (they are inputs
of the HKDF), so tampering with them makes the unwrap fail; `uv` is only a hint for the page (which
userVerification to ask for); the authoritative copy is in the encrypted label. The slot's params stay {}.

What older code does with such a slot. A cryptoluggage without this module sees an unknown JSON container: it is not
FIDO2-shaped (so no FIDO2 attempt is made for it), the TPM factor rejects it as foreign, no factor opens it, and
list_keyslots shows its label type "passkey" verbatim. The other slots are unaffected. (Public, pre-unlock counters
of an older version call it "fido2": they only infer.)

PRF compatibility with CTAP. The WebAuthn PRF output is the CTAP hmac-secret output over
salt1 = SHA-256("WebAuthn PRF" || 0x00 || input) for the credential, so a credential kept on a ROAMING security key
can also be unlocked by PasskeyDeviceFactor (python-fido2 does exactly that conversion). A platform or synced passkey
cannot: its secret never leaves the browser/OS.
"""
import base64
import binascii
import functools
import hashlib
import hmac
import json
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .luggage import (BadPasswordOrCorruptedException, KeyslotError, KeyslotFactor, LuggageAEAD,
                      _keyslot_wrap_aad)

PASSKEY_SLOT_TYPE = "passkey"
CONTAINER_TYPE = "passkey"
CONTAINER_VERSION = 1

# Permanent constants: changing any of them orphans every enrolled passkey slot.
PASSKEY_RP_ID = "localhost"
PASSKEY_ORIGIN = "http://localhost"          # the CLI path's client data origin (the browser uses the real one)
PRF_OUTPUT_BYTES = 32
SALT_BYTES = 32
MIN_CREDENTIAL_ID_BYTES = 16                 # WebAuthn: credential ids are at least 16 bytes long
MAX_CREDENTIAL_ID_BYTES = 1023               # ... and at most 1023
MAX_CONTAINER_BYTES = 8 * 1024
MAX_PASSKEY_SLOTS = 64                       # what the public listing returns at most (a bound, not a rule)
PASSKEY_ATTACHMENTS = ("platform", "cross-platform")

_PRF_INPUT_DOMAIN = b"WebAuthn PRF\x00"
_PASSKEY_KEK_INFO = b"cryptoluggage-passkey-kek-v1\x00"


def prf_salt(salt: bytes) -> bytes:
    """The hmac-secret salt a CTAP authenticator receives for a WebAuthn PRF input (WebAuthn level 3, "prf")."""
    return hashlib.sha256(_PRF_INPUT_DOMAIN + bytes(salt)).digest()


def b64encode(data: bytes) -> str:
    return base64.b64encode(bytes(data)).decode("ascii")


def b64decode(text, what: str, min_len: int = 0, max_len: int = 4096) -> bytes:
    """Base64 of a bounded length. The standard and the url-safe alphabet are both accepted, since a page may hold
    either, and missing padding is added. Whitespace and any other character are refused."""
    if not isinstance(text, str):
        raise KeyslotError(f"{what} must be a base64 string.")
    if len(text) > ((max_len + 2) // 3) * 4:
        raise KeyslotError(f"{what} is too long.")
    try:
        raw = base64.b64decode(text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError) as ex:
        raise KeyslotError(f"{what} is not valid base64.") from ex
    if not (min_len <= len(raw) <= max_len):
        raise KeyslotError(f"{what} has a wrong length.")
    return raw


def parse_container(wrapped: bytes):
    """The validated public fields of a passkey slot's wrapped_key, or None if it is not one (or is malformed):
    {"credential_id": bytes, "salt": bytes, "uv": bool | None, "ct": bytes}. Never raises."""
    try:
        if len(wrapped) > MAX_CONTAINER_BYTES:
            return None
        container = json.loads(bytes(wrapped).decode("utf-8"))
        if (not isinstance(container, dict) or container.get("t") != CONTAINER_TYPE
                or container.get("v") != CONTAINER_VERSION):
            return None
        uv = container.get("uv")
        if uv is not None and not isinstance(uv, bool):
            return None
        return {
            "credential_id": b64decode(container.get("cred"), "cred", MIN_CREDENTIAL_ID_BYTES, MAX_CREDENTIAL_ID_BYTES),
            "salt": b64decode(container.get("salt"), "salt", SALT_BYTES, SALT_BYTES),
            "uv": uv,
            "ct": b64decode(container.get("ct"), "ct", 1, MAX_CONTAINER_BYTES),
        }
    except (KeyslotError, ValueError, UnicodeDecodeError, TypeError, AttributeError):
        return None


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def derive_kek(prf_output, salt: bytes, luggage_id, slot_id: str, credential_id: bytes) -> bytes:
    """HKDF-SHA256 over the PRF output: salt = the slot's salt, info = domain || luggage_id || credential id ||
    slot_id (length-prefixed). The PRF output is never used as a key directly. A wrong length refuses."""
    if len(prf_output) != PRF_OUTPUT_BYTES:
        raise KeyslotError("The passkey returned a secret of the wrong length.")
    info = (_PASSKEY_KEK_INFO + _lp((luggage_id or "").encode("utf-8")) + _lp(bytes(credential_id))
            + _lp(slot_id.encode("utf-8")))
    return HKDF(algorithm=hashes.SHA256(), length=LuggageAEAD.key_length_bytes, salt=bytes(salt),
                info=info).derive(bytes(prf_output))


def _zero(buf) -> None:
    if isinstance(buf, bytearray):
        for index in range(len(buf)):
            buf[index] = 0


class PasskeyFactor(KeyslotFactor):
    """A passkey whose PRF output the page already computed.

    To ENROL: PasskeyFactor(credential_id, prf_output, salt=<the 32 random bytes the PRF was asked for>, uv=...).
    To UNLOCK: PasskeyFactor(credential_id, prf_output): the salt of each slot comes from the slot itself, and only the
    slots of that credential are tried (a PRF output is only valid for the salt it was computed with: a slot whose salt
    differs from the one used simply does not open). The instance keeps the PRF output only until clear() (called by
    the server right after use)."""
    slot_type = PASSKEY_SLOT_TYPE

    def __init__(self, credential_id: bytes, prf_output, salt: bytes = None, uv: bool = False,
                 attachment: str = None, used_salt: bytes = None):
        super().__init__()
        credential_id = bytes(credential_id)
        if not (MIN_CREDENTIAL_ID_BYTES <= len(credential_id) <= MAX_CREDENTIAL_ID_BYTES):
            raise KeyslotError("The passkey's credential id has a wrong length.")
        if len(prf_output) != PRF_OUTPUT_BYTES:
            raise KeyslotError("The passkey returned a secret of the wrong length.")
        if salt is not None and len(salt) != SALT_BYTES:
            raise KeyslotError("The passkey salt has a wrong length.")
        if attachment is not None and attachment not in PASSKEY_ATTACHMENTS:
            attachment = None
        self.credential_id = credential_id
        self._prf = bytearray(prf_output)
        self.salt = bytes(salt) if salt is not None else None       # enrolment: the salt the PRF was computed with
        self.uv = bool(uv)
        self.attachment = attachment
        self.used_salt = bytes(used_salt) if used_salt is not None else None     # unlock: see _unlock_salt

    def clear(self) -> None:
        """Zero the PRF output held by this factor."""
        _zero(self._prf)

    # --- KeyslotFactor contract ----------------------------------------------------------------
    def new_slot_params(self) -> dict:
        return {}

    def wrap(self, master_key: bytes, luggage_id, slot_id: str, slot_params: dict) -> bytes:
        if slot_params:
            raise KeyslotError("A passkey keyslot never has slot parameters.")
        if self.salt is None:
            raise KeyslotError("Enrolling a passkey needs the salt its secret was computed with.")
        kek = derive_kek(self._prf, self.salt, luggage_id, slot_id, self.credential_id)
        token = LuggageAEAD(kek).encrypt_binary(master_key, aad=_keyslot_wrap_aad(luggage_id, slot_id))
        return json.dumps({
            "t": CONTAINER_TYPE, "v": CONTAINER_VERSION, "cred": b64encode(self.credential_id),
            "salt": b64encode(self.salt), "uv": self.uv, "ct": b64encode(token)}, separators=(",", ":")).encode("utf-8")

    def unwrap(self, wrapped: bytes, luggage_id, slot_id: str, slot_params: dict):
        if slot_params:
            return None
        parsed = parse_container(wrapped)
        if parsed is None:
            return None
        if not hmac.compare_digest(parsed["credential_id"], self.credential_id):
            return None
        if self.salt is not None and not hmac.compare_digest(parsed["salt"], self.salt):
            return None
        if self.used_salt is not None and not hmac.compare_digest(parsed["salt"], self.used_salt):
            return None
        kek = derive_kek(self._prf, parsed["salt"], luggage_id, slot_id, parsed["credential_id"])
        try:
            master_key = LuggageAEAD(kek).decrypt_binary(parsed["ct"], aad=_keyslot_wrap_aad(luggage_id, slot_id))
        except BadPasswordOrCorruptedException:
            return None
        if len(master_key) != LuggageAEAD.key_length_bytes:
            return None
        return master_key

    def device_id(self):
        return "passkey:" + hashlib.sha256(self.credential_id).hexdigest()[:16]

    def label_extra(self) -> dict:
        return {
            "rp_id": PASSKEY_RP_ID,
            "uv": "required" if self.uv else "discouraged",
            "prf": "webauthn-prf-v1",
            "attachment": self.attachment,
            "credential_id": b64encode(self.credential_id),
        }


def public_passkeys_of(slots: list) -> list:
    """The public passkey descriptions in a list of raw slot dicts, in file order:
    [{"credential_id": base64, "salt": base64, "uv": bool | None, "slot": <index>}]. At most MAX_PASSKEY_SLOTS."""
    found = []
    for index, slot in enumerate(slots):
        if not isinstance(slot, dict) or slot.get("params"):
            continue
        try:
            wrapped = base64.b64decode(slot.get("wrapped_key", ""), validate=True)
        except (binascii.Error, ValueError, TypeError):
            continue
        parsed = parse_container(wrapped)
        if parsed is None:
            continue
        found.append({"credential_id": b64encode(parsed["credential_id"]), "salt": b64encode(parsed["salt"]),
                      "uv": parsed["uv"], "slot": index})
        if len(found) >= MAX_PASSKEY_SLOTS:
            break
    return found


def new_salt() -> bytes:
    return secrets.token_bytes(SALT_BYTES)


# --- the CLI path: a credential on a ROAMING security key -------------------------------------------------

@functools.lru_cache(maxsize=1)
def _device_factor_class():
    """PasskeyDeviceFactor, built lazily so that this module never imports `fido2` at import time."""
    from .fido2_keyslot import (Fido2Factor, Fido2NoCredentialError, DEFAULT_ENROLL_TIMEOUT_MS, cancellable,
                                start_pin_attempts, _describe_client_error, _require_fido2)

    class PasskeyDeviceFactor(Fido2Factor):
        """Unlocks (and enrols) passkey slots through a CTAP2 security key plugged into THIS machine, with python-fido2's
        own `prf` extension (WebAuthn PRF -> hmac-secret over SHA-256("WebAuthn PRF\\0" || salt)). Same device rules as
        Fido2Factor (exactly one key, PIN prompts through the interaction). A platform or synced passkey is not on any
        key: nothing opens, which the caller reports as such."""
        slot_type = PASSKEY_SLOT_TYPE

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._prf_cache = {}                 # (credential_id, salt, uv) -> prf output bytes
            self._prf_failures = {}              # (credential_id, salt, uv) -> (exception class, message)
            self._enrol = None                   # (credential_id, salt, uv) while enrolling
            self.attachment = "cross-platform"
            self.no_credential = False           # the key answered: it does not hold the credential

        # -- client --
        def _client(self):
            if self._client_obj is not None:
                return self._client_obj
            if self._race_devices:
                # The FIDO2 touch race (Fido2Factor, race=True) hands over the LIST of connected keys; a passkey slot is
                # never raced: its assertion may ask for a PIN, and a PIN offered to the wrong key is recorded there as
                # a wrong guess. Silently taking the first key would also miss the one that holds the passkey.
                self.last_error = (f"{len(self._race_devices)} FIDO2 security keys connected at once - a passkey slot "
                                   f"needs exactly one")
                raise KeyslotError(
                    f"{len(self._race_devices)} FIDO2 security keys are connected at once: a passkey slot is opened "
                    f"with exactly one. Unplug all but the one you mean, or pass --fido2-device.")
            _require_fido2()
            from fido2.client import Fido2Client, ClientError, DefaultClientDataCollector
            from fido2.ctap2.extensions import HmacSecretExtension
            device = self._resolve_device()
            if getattr(device, "os_managed", False):
                self.last_error = "a passkey slot needs the key itself, not the Windows WebAuthn API"
                raise KeyslotError("A passkey keyslot cannot be used through the Windows WebAuthn API yet (it needs the "
                                   "key's own PIN protocol). Open this luggage in the browser page of `cl gui`, which "
                                   "uses Windows' own prompts there, or with another way.")
            try:
                client = Fido2Client(
                    device,
                    DefaultClientDataCollector(
                        origin=PASSKEY_ORIGIN,
                        verify=lambda rp_id, origin: rp_id == PASSKEY_RP_ID and origin == PASSKEY_ORIGIN),
                    self.interaction, extensions=[HmacSecretExtension()])
            except ClientError as ex:
                raise KeyslotError(f"Could not talk to this FIDO2 device: {ex}") from ex
            self._client_obj = client
            self._info_obj = client.info
            return client

        def _assert_prf(self, credential_id: bytes, salt: bytes, uv: str):
            """(prf_output, user_verified) for one credential and salt: one touch. Raises Fido2NoCredentialError when
            this key does not hold the credential (no touch), KeyslotError for any other failure."""
            _require_fido2()
            from fido2.client import ClientError
            from fido2.ctap import CtapError
            self._refuse_after_rejected_pin(uv)
            client = self._client()
            options = {
                "rpId": PASSKEY_RP_ID, "challenge": secrets.token_bytes(32), "userVerification": uv,
                "timeout": self.timeout_ms,
                "allowCredentials": [{"type": "public-key", "id": credential_id}],
                "extensions": {"prf": {"eval": {"first": bytes(salt)}}},
            }
            try:
                with cancellable(self.timeout_ms) as cancellation:
                    selection = client.get_assertion(options, event=cancellation.event)
            except ClientError as ex:
                cause = getattr(ex, "cause", None)
                if (ex.code == ClientError.ERR.DEVICE_INELIGIBLE
                        and getattr(cause, "code", None) == CtapError.ERR.NO_CREDENTIALS):
                    self.last_error = "this key does not hold that passkey"
                    raise Fido2NoCredentialError("This device does not hold that passkey.") from ex
                detail = _describe_client_error(ex, cancellation)
                self.last_error = f"{type(ex).__name__}: {detail}"
                self._note_pin_rejection(detail)
                raise KeyslotError(f"Passkey assertion failed: {detail}") from ex
            response = selection.get_response(0)
            prf = response.client_extension_results.prf
            first = getattr(getattr(prf, "results", None), "first", None) if prf is not None else None
            if first is None:
                self.last_error = "this key returned no PRF output"
                raise KeyslotError("This device returned no PRF output for that passkey (no hmac-secret support?).")
            verified = bool(selection.get_assertions()[0].auth_data.is_user_verified())
            return bytes(first), verified

        def _prf_for(self, credential_id: bytes, salt: bytes, uv: str):
            key = (credential_id, salt, uv)
            if key in self._prf_failures:
                kind, message = self._prf_failures[key]
                raise kind(message)
            if key not in self._prf_cache:
                try:
                    self._prf_cache[key] = self._assert_prf(credential_id, salt, uv)
                except Exception as ex:
                    self._prf_failures[key] = (type(ex) if isinstance(ex, KeyslotError) else KeyslotError, str(ex))
                    raise
            return self._prf_cache[key]

        # -- unlock --
        def kek(self, luggage_id, slot_params):
            raise NotImplementedError

        def unwrap(self, wrapped: bytes, luggage_id, slot_id: str, slot_params: dict):
            parsed = parse_container(wrapped)
            if parsed is None or slot_params:
                return None
            self._luggage_id = luggage_id
            uv = "required" if parsed["uv"] else "discouraged"
            try:
                prf, verified = self._prf_for(parsed["credential_id"], parsed["salt"], uv)
            except Fido2NoCredentialError:
                self.no_credential = True
                return None
            helper = PasskeyFactor(parsed["credential_id"], prf, used_salt=parsed["salt"])
            try:
                master_key = helper.unwrap(wrapped, luggage_id, slot_id, slot_params)
            finally:
                helper.clear()
            if master_key is not None:
                self._last_unwrap_uv[slot_id] = verified         # checked against the label by verify_post_unlock
            return master_key

        # -- enrol (key add --passkey) --
        def enrol_credential(self, require_uv: bool = None, touch_only: bool = False):
            """Create a credential for rpId localhost on this key, then take two PRF outputs (secret and check, one touch
            each) over a fresh salt. :return: a PasskeyFactor ready for Luggage.enroll_keyslot. Refuses (KeyslotError) when
            the key has no PRF/hmac-secret support or the two outputs differ, or when a PIN would not protect the slot on this
            key. :param touch_only: enrol without user verification even though the key has a PIN."""
            _require_fido2()
            from fido2.client import ClientError
            start_pin_attempts(self.interaction)
            client = self._client()
            if "hmac-secret" not in client.info.extensions:
                raise KeyslotError("This security key does not support the hmac-secret extension (WebAuthn PRF): it cannot "
                                   "hold a passkey slot. No keyslot was enrolled.")
            # Like a browser's "preferred": verify the user when the key has a PIN or biometric configured, else touch only
            # (python-fido2 would refuse "preferred" on a key that has the capability but nothing set up).
            info = client.info
            configured = any(info.options.get(name) for name in ("uv", "clientPin", "bioEnroll")) \
                or bool(info.options.get("alwaysUv"))
            uv_request = "required" if configured and not touch_only else "discouraged"
            options = {
                "rp": {"id": PASSKEY_RP_ID, "name": "cryptoluggage"},
                "user": {"id": secrets.token_bytes(16), "name": "cryptoluggage", "displayName": "cryptoluggage"},
                "challenge": secrets.token_bytes(32),
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                "authenticatorSelection": {"residentKey": "discouraged", "userVerification": uv_request},
                "timeout": DEFAULT_ENROLL_TIMEOUT_MS,
                "extensions": {"prf": {}},
            }
            self._phase("create")
            try:
                with cancellable(DEFAULT_ENROLL_TIMEOUT_MS) as cancellation:
                    created = client.make_credential(options, event=cancellation.event)
            except ClientError as ex:
                detail = _describe_client_error(ex, cancellation)
                self._note_pin_rejection(detail)
                raise KeyslotError(f"Could not create the passkey: {detail}") from ex
            enabled = getattr(created.client_extension_results.prf, "enabled", None) \
                if created.client_extension_results.prf is not None else None
            if not enabled:
                raise KeyslotError("This security key did not enable the PRF extension: it cannot hold a passkey slot. "
                                   "No keyslot was enrolled.")
            credential_id = bytes(created.raw_id)
            salt = new_salt()
            self._phase("check")
            secret, uv_secret = self._assert_prf(credential_id, salt, uv_request)
            self._phase("verify")
            check, uv_check = self._assert_prf(credential_id, salt, uv_request)
            if not hmac.compare_digest(secret, check) or uv_secret != uv_check:
                raise KeyslotError("The key did not return the same secret twice: it cannot hold a passkey slot. "
                                   "No keyslot was enrolled.")
            if require_uv is not None and uv_secret != require_uv:
                raise KeyslotError("User verification did not match what was asked for. No keyslot was enrolled.")
            if uv_secret:
                # A PIN is only a second factor if the key derives a DIFFERENT secret once the user is verified. Keys with
                # one hmac-secret CredRandom for both states (some CTAP 2.0 era keys) return the same bytes for a bare
                # touch, so anyone holding the key and the file could skip the PIN. Ask once more, touch only.
                self._phase("compare")
                bare, bare_uv = self._assert_prf(credential_id, salt, "discouraged")
                if not bare_uv and hmac.compare_digest(secret, bare):
                    raise KeyslotError(
                        "This key returns the same secret with and without its PIN, so the PIN would not protect this "
                        "slot (anyone with the key and the file could open it with a touch). No keyslot was enrolled. "
                        "Add it without a PIN (`key add --passkey --touch-only`) if a touch alone is what you want.")
            self.product_name = self.product_name or getattr(self._device, "product_name", None)
            return PasskeyFactor(credential_id, secret, salt=salt, uv=uv_secret, attachment="cross-platform")

        def verify_post_unlock(self, slot_id: str, label: dict) -> None:
            """The user-verification post-check a FIDO2 slot has (Fido2Factor.verify_post_unlock), for a passkey slot:
            the encrypted label records whether the passkey was enrolled with user verification (a PIN or biometric),
            and the assertion that just opened the slot must agree. The public `uv` hint that chose the assertion's
            userVerification is unauthenticated: on a key with ONE hmac-secret CredRandom for both states (CTAP 2.0
            era) a touch-only assertion unwraps a slot enrolled with the PIN, so flipping the hint would turn a
            PIN-protected slot into a touch-only one. Also drift: a key reset to no PIN."""
            observed = self._last_unwrap_uv.get(slot_id)
            if observed is None:
                return
            recorded = label.get("uv")
            seen = "required" if observed else "discouraged"
            if recorded not in (None, seen):
                raise BadPasswordOrCorruptedException(
                    f"This passkey keyslot was enrolled with user verification {recorded!r}, but the key verified "
                    f"{seen!r} just now: refusing to open with it. Open this Luggage another way, `key remove` this "
                    f"slot and add the passkey again (`key add --passkey`, or in `cl gui`).")

    PasskeyDeviceFactor.__module__ = __name__
    return PasskeyDeviceFactor


def PasskeyDeviceFactor(*args, **kwargs):
    """Construct the CLI's security-key unlocker for passkey slots (see _device_factor_class)."""
    return _device_factor_class()(*args, **kwargs)
