#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A software CTAP2.1 authenticator, for testing Fido2Factor (cryptoluggage/fido2_keyslot.py)
without real hardware.

Injected at the CTAP transport level (FakeCtap2Device implements fido2.ctap.CtapDevice's
call()), so every layer above it - Fido2Client, Ctap2, ClientPin, the CBOR encoding, the
HmacSecretExtension's ECDH+AES-CBC salt encryption - is real python-fido2 code, exercising
the exact code path a real authenticator would. This module only plays the authenticator's
side of that protocol: GET_INFO, CLIENT_PIN (key agreement / PIN token issuance / retries),
MAKE_CREDENTIAL and GET_ASSERTION (+ GET_NEXT_ASSERTION), each backed by real state (actual
resident credentials, actual per-credential CredRandom secrets, an actual PIN and its retry
counter) so a wrong PIN, a mismatched salt auth, or an absent credential genuinely fails
rather than being permitted by construction.

Reuses fido2's own PinProtocolV2 for the crypto side (encrypt/decrypt/authenticate are public
and symmetric - the same class both a real authenticator's firmware and a real client use),
rather than reimplementing CTAP2's ECDH+HKDF+AES-CBC pin/uv protocol from scratch.
"""
import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from fido2 import cbor
from fido2.cose import ES256
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2.base import Ctap2, Info
from fido2.ctap2.pin import ClientPin, PinProtocolV2
from fido2.hid import CAPABILITY, CTAPHID
from fido2.utils import bytes2int, int2bytes
from fido2.webauthn import Aaguid, AttestedCredentialData, AuthenticatorData


class _CtapFail(Exception):
    """Internal: a handler raises this to fail the whole call with a specific CTAP error
    code, caught once at the top of FakeCtap2Device.call()."""

    def __init__(self, code):
        super().__init__(str(code))
        self.code = code


@dataclass
class _Credential:
    rp_id: str
    user_id: bytes
    private_key: object
    cred_random_no_uv: bytes
    cred_random_uv: bytes
    sign_count: int = 0


@dataclass
class _PinToken:
    token: bytes
    permissions: int


@dataclass
class _PendingAssertion:
    credential_id: bytes
    rp_id: str
    client_data_hash: bytes
    verified_uv: bool
    hmac_input: dict = None


class FakeCtap2Device(CtapDevice):
    """A software CTAP2.1 authenticator supporting resident credentials and the hmac-secret
    extension - just enough of the spec for Fido2Factor's needs, with real per-operation
    semantics (wrong PIN decrements the real retry counter and fails; a UV-inconsistent
    assertion derives from the "other" CredRandom, which callers can tell apart; a
    getAssertion with no matching resident credential returns NO_CREDENTIALS with no touch).

    :param product_name: exposed as .product_name (CtapHidDevice has this; plain CtapDevice
      does not - Fido2Factor reads it via getattr(dev, "product_name", None)).
    :param supports_rk: whether resident (discoverable) credentials are supported.
      cryptoluggage refuses a device without this - see key add-hw-key.
    :param has_pin_capability: whether this device can EVER have a PIN/UV configured at all
      (False models a key with no such capability - the "none" uv_capability case).
    :param pin: the currently configured PIN (None = not configured yet - the
      "unconfigured" uv_capability case, if has_pin_capability is True).
    :param always_uv: models "Always Require UV" - every DISCOURAGED request is escalated
      to REQUIRED (CTAP2_ERR_PUAT_REQUIRED, matching what Fido2Client's own retry handles).
    :param aaguid: 16 bytes, defaults to a fixed test value (stable across a test run).
    :param single_cred_random: models a CTAP 2.0-era hmac-secret implementation, which keeps
      ONE CredRandom per credential regardless of whether user verification was performed
      (CTAP 2.1 introduced the CredRandomWithUV/CredRandomWithoutUV split). On such a key a
      UV-drifted assertion still derives the same KEK - the only case in which
      Fido2Factor.verify_post_unlock's mismatch branch is actually reachable.
    """

    def __init__(self, product_name="Fake FIDO2 Key", supports_rk=True,
                 has_pin_capability=True, pin=None, always_uv=False,
                 aaguid=b"\x01" * 16, pin_retries=8, single_cred_random=False):
        self.product_name = product_name
        self.supports_rk = supports_rk
        self.has_pin_capability = has_pin_capability
        self.pin = pin
        self.always_uv = always_uv
        self.aaguid = aaguid
        self.pin_retries = pin_retries
        self.single_cred_random = single_cred_random
        self.power_cycle_state = False

        self.credentials: "dict[bytes, _Credential]" = {}
        self._resident_by_key: "dict[tuple, bytes]" = {}  # (rp_id, user_id) -> credential_id
        self._pending_assertions: "list[_PendingAssertion]" = []
        # Real authenticators keep one ECDH keyAgreement keypair alive across many
        # getKeyAgreement calls (typically for the whole "boot session"), not a fresh one
        # per call - python-fido2's own client legitimately calls getKeyAgreement TWICE
        # within a single logical get_assertion (once for the pinUvAuthToken, once more for
        # the hmac-secret extension's own salt encryption); regenerating this per call would
        # invalidate the first exchange before it's used, which no real device does.
        self._server_ecdh_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        self._active_token = None

        # Counters a test can inspect afterwards - real touches/PIN uses only, never
        # touch-free operations (GET_INFO, CLIENT_PIN key agreement / retry queries).
        self.touch_count = 0
        self.make_credential_count = 0
        self.get_assertion_count = 0

    # --- CtapDevice interface --------------------------------------------------------------

    @property
    def capabilities(self) -> int:
        return CAPABILITY.CBOR

    @classmethod
    def list_devices(cls):
        return iter(())

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        if event is not None and event.is_set():
            return self._error(CtapError.ERR.KEEPALIVE_CANCEL)
        if cmd != CTAPHID.CBOR or not data:
            return self._error(CtapError.ERR.INVALID_COMMAND)
        ctap_cmd = data[0]
        try:
            body = cbor.decode(data[1:]) if len(data) > 1 else {}
        except Exception:
            return self._error(CtapError.ERR.INVALID_CBOR)
        try:
            if ctap_cmd == Ctap2.CMD.GET_INFO:
                return self._handle_get_info()
            if ctap_cmd == Ctap2.CMD.CLIENT_PIN:
                return self._handle_client_pin(body)
            if ctap_cmd == Ctap2.CMD.MAKE_CREDENTIAL:
                return self._handle_make_credential(body)
            if ctap_cmd == Ctap2.CMD.GET_ASSERTION:
                return self._handle_get_assertion(body)
            if ctap_cmd == Ctap2.CMD.GET_NEXT_ASSERTION:
                return self._handle_get_next_assertion()
        except _CtapFail as ex:
            return self._error(ex.code)
        return self._error(CtapError.ERR.INVALID_COMMAND)

    # --- response helpers --------------------------------------------------------------

    @staticmethod
    def _respond(mapping: dict) -> bytes:
        return bytes([0]) + cbor.encode(mapping)

    @staticmethod
    def _error(code) -> bytes:
        return bytes([int(code)])

    # --- GET_INFO ------------------------------------------------------------------------

    def _handle_get_info(self) -> bytes:
        options = {"rk": self.supports_rk, "pinUvAuthToken": True, "plat": False}
        if self.has_pin_capability:
            options["clientPin"] = self.pin is not None
        if self.always_uv:
            options["alwaysUv"] = True
        info = Info(
            versions=["FIDO_2_1"], extensions=["hmac-secret"], aaguid=Aaguid(self.aaguid),
            options=options, max_msg_size=2048,
            # A real hmac-secret-capable authenticator supports the PIN/UV auth protocol
            # regardless of whether a PIN is actually configured - the salts must be
            # encrypted under it either way (see HmacSecretExtension). Only the "clientPin"/
            # "uv" OPTION keys above reflect actual PIN/UV capability/configuration.
            pin_uv_protocols=[2], max_creds_in_list=10, max_cred_id_length=128)
        return self._respond(dict(info))

    # --- CLIENT_PIN ------------------------------------------------------------------------

    def _ecdh_shared_secret(self, peer_cose: dict) -> bytes:
        if self._server_ecdh_key is None or peer_cose is None:
            raise _CtapFail(CtapError.ERR.MISSING_PARAMETER)
        x, y = bytes2int(peer_cose[-2]), bytes2int(peer_cose[-3])
        peer_public_key = ec.EllipticCurvePublicNumbers(
            x, y, ec.SECP256R1()).public_key(default_backend())
        z = self._server_ecdh_key.exchange(ec.ECDH(), peer_public_key)
        return PinProtocolV2().kdf(z)

    def _handle_client_pin(self, body: dict) -> bytes:
        sub_cmd = body.get(2)
        if sub_cmd == ClientPin.CMD.GET_KEY_AGREEMENT:
            numbers = self._server_ecdh_key.public_key().public_numbers()
            cose_key = {1: 2, 3: -25, -1: 1,
                       -2: int2bytes(numbers.x, 32), -3: int2bytes(numbers.y, 32)}
            return self._respond({ClientPin.RESULT.KEY_AGREEMENT: cose_key})
        if sub_cmd == ClientPin.CMD.GET_PIN_RETRIES:
            result = {ClientPin.RESULT.PIN_RETRIES: self.pin_retries}
            if self.power_cycle_state:
                result[ClientPin.RESULT.POWER_CYCLE_STATE] = True
            return self._respond(result)
        if sub_cmd in (ClientPin.CMD.GET_TOKEN_USING_PIN,
                       ClientPin.CMD.GET_TOKEN_USING_PIN_LEGACY):
            return self._handle_get_token_using_pin(body)
        return self._error(CtapError.ERR.INVALID_SUBCOMMAND)

    def _handle_get_token_using_pin(self, body: dict) -> bytes:
        if self.pin is None:
            return self._error(CtapError.ERR.PIN_NOT_SET)
        if self.power_cycle_state:
            return self._error(CtapError.ERR.PIN_BLOCKED)
        if self.pin_retries <= 0:
            return self._error(CtapError.ERR.PIN_BLOCKED)
        pin_hash_enc = body.get(6)
        try:
            shared_secret = self._ecdh_shared_secret(body.get(3))
        except _CtapFail as ex:
            return self._error(ex.code)
        if pin_hash_enc is None:
            return self._error(CtapError.ERR.MISSING_PARAMETER)
        protocol = PinProtocolV2()
        try:
            pin_hash = protocol.decrypt(shared_secret, pin_hash_enc)
        except Exception:
            pin_hash = None
        expected_hash = hashlib.sha256(self.pin.encode("utf-8")).digest()[:16]
        if pin_hash != expected_hash:
            self.pin_retries -= 1
            if self.pin_retries <= 0:
                self.power_cycle_state = True
                return self._error(CtapError.ERR.PIN_BLOCKED)
            return self._error(CtapError.ERR.PIN_INVALID)
        # A correct PIN resets the retry counter - real semantics (otherwise a wrong-then-
        # right sequence would permanently lower the budget).
        self.pin_retries = 8
        permissions = body.get(9) or 0
        token = secrets.token_bytes(32)
        self._active_token = _PinToken(token=token, permissions=permissions)
        token_enc = protocol.encrypt(shared_secret, token)
        return self._respond({ClientPin.RESULT.PIN_UV_TOKEN: token_enc})

    def _verify_pin_auth(self, client_data_hash: bytes, pin_uv_param, pin_uv_protocol,
                         required_permission) -> bool:
        """Returns whether this operation is UV-performed (a valid pin_uv_param was given
        and matched). Raises _CtapFail for anything that doesn't check out - a wrong/stale/
        wrongly-scoped token is a real failure here, not permitted by construction."""
        if pin_uv_param is None:
            return False
        if self._active_token is None or pin_uv_protocol != 2:
            raise _CtapFail(CtapError.ERR.PIN_AUTH_INVALID)
        expected = PinProtocolV2().authenticate(self._active_token.token, client_data_hash)
        if not hmac.compare_digest(expected, bytes(pin_uv_param)):
            raise _CtapFail(CtapError.ERR.PIN_AUTH_INVALID)
        if not (self._active_token.permissions & required_permission):
            raise _CtapFail(CtapError.ERR.PIN_AUTH_INVALID)
        # CTAP 2.1 (6.5.5.7): the mc permission is cleared once a makeCredential used the token, so it
        # cannot be replayed into a second credential. The ga permission is NOT cleared by a
        # getAssertion: a platform makes a silent pre-flight getAssertion (up=false, to trim the
        # allow list) and then the real one with the same token - python-fido2's client does exactly
        # that whenever allowCredentials is given, and real keys accept it. Clearing ga here made every
        # PIN-protected allow-list assertion (a passkey slot's) fail with PIN_AUTH_INVALID.
        if required_permission == ClientPin.PERMISSION.MAKE_CREDENTIAL:
            self._active_token.permissions &= ~required_permission
        return True

    # --- credential minting (shared by MAKE_CREDENTIAL and direct test seeding) ------------

    def mint_resident_credential(self, rp_id: str, user_id: bytes) -> bytes:
        """Directly create a resident credential, bypassing CTAP entirely - for seeding a
        device with pre-existing credentials in a test (e.g. the multi-candidate-KEK case:
        two cryptoluggage-shaped credentials, same rp_id, different user_id). Overwrites any
        existing resident credential for the same (rp_id, user_id), exactly like a real
        makeCredential would."""
        return self._create_credential(rp_id, user_id, resident=True)

    def _create_credential(self, rp_id: str, user_id: bytes, resident: bool) -> bytes:
        key = (rp_id, user_id)
        if resident and key in self._resident_by_key:
            # CTAP2.1-mandated overwrite of the existing resident credential for this
            # (rp.id, user.id) - a fresh CredRandom, breaking any Luggage relying on the old
            # one. Exercised directly by test_makecredential_overwrites_same_rp_user.
            del self.credentials[self._resident_by_key[key]]
        private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        credential_id = secrets.token_bytes(32)
        credential = _Credential(
            rp_id=rp_id, user_id=user_id, private_key=private_key,
            cred_random_no_uv=secrets.token_bytes(32), cred_random_uv=secrets.token_bytes(32))
        self.credentials[credential_id] = credential
        if resident:
            self._resident_by_key[key] = credential_id
        return credential_id

    # --- MAKE_CREDENTIAL -------------------------------------------------------------------

    def _handle_make_credential(self, body: dict) -> bytes:
        client_data_hash = body.get(1)
        rp = body.get(2) or {}
        user = body.get(3) or {}
        key_params = body.get(4) or []
        extensions = body.get(6) or {}
        options = body.get(7) or {}
        pin_uv_param = body.get(8)
        pin_uv_protocol = body.get(9)

        if not any(p.get("alg") == -7 for p in key_params):
            return self._error(CtapError.ERR.UNSUPPORTED_ALGORITHM)
        rk_requested = bool(options.get("rk"))
        if rk_requested and not self.supports_rk:
            return self._error(CtapError.ERR.UNSUPPORTED_OPTION)
        user_verification_requested = bool(options.get("uv"))
        try:
            verified_uv = self._verify_pin_auth(
                client_data_hash, pin_uv_param, pin_uv_protocol,
                ClientPin.PERMISSION.MAKE_CREDENTIAL)
        except _CtapFail as ex:
            return self._error(ex.code)
        verified_uv = verified_uv or user_verification_requested

        rp_id = rp.get("id")
        credential_id = self._create_credential(rp_id, user.get("id"), resident=rk_requested)
        credential = self.credentials[credential_id]
        self.touch_count += 1
        self.make_credential_count += 1

        hmac_requested = extensions.get("hmac-secret") is True
        response_extensions = {"hmac-secret": True} if hmac_requested else None
        flags = AuthenticatorData.FLAG.AT | AuthenticatorData.FLAG.UP
        if verified_uv:
            flags |= AuthenticatorData.FLAG.UV
        if response_extensions is not None:
            flags |= AuthenticatorData.FLAG.ED
        cose_public_key = ES256.from_cryptography_key(credential.private_key.public_key())
        credential_data = AttestedCredentialData.create(
            Aaguid(self.aaguid), credential_id, cose_public_key)
        auth_data = AuthenticatorData.create(
            hashlib.sha256(rp_id.encode("utf-8")).digest(), flags, credential.sign_count,
            bytes(credential_data), response_extensions)
        # fmt "none": no attestation signature at all - nothing in cryptoluggage validates
        # attestation, so there is nothing worth signing here.
        return self._respond({1: "none", 2: bytes(auth_data), 3: {}})

    # --- GET_ASSERTION / GET_NEXT_ASSERTION -------------------------------------------------

    def _handle_get_assertion(self, body: dict) -> bytes:
        rp_id = body.get(1)
        client_data_hash = body.get(2)
        allow_list = body.get(3)
        extensions = body.get(4) or {}
        options = body.get(5) or {}
        pin_uv_param = body.get(6)
        pin_uv_protocol = body.get(7)

        try:
            verified_uv = self._verify_pin_auth(
                client_data_hash, pin_uv_param, pin_uv_protocol,
                ClientPin.PERMISSION.GET_ASSERTION)
        except _CtapFail as ex:
            return self._error(ex.code)
        verified_uv = verified_uv or bool(options.get("uv"))

        if allow_list:
            allowed_ids = {cred.get("id") for cred in allow_list}
            candidate_ids = [cid for cid in self.credentials if cid in allowed_ids]
        else:
            # Discovery: every resident credential for this rp_id - matches
            # authenticatorGetAssertion's allowList-omitted behavior. No touch collected
            # before this point (matches the spec text the enrollment discovery rule
            # depends on): returned here with zero prior state change.
            candidate_ids = [cid for cid, cred in self.credentials.items()
                             if cred.rp_id == rp_id
                             and self._resident_by_key.get((rp_id, cred.user_id)) == cid]
        if not candidate_ids:
            return self._error(CtapError.ERR.NO_CREDENTIALS)

        self.touch_count += 1
        self.get_assertion_count += 1
        hmac_input = extensions.get("hmac-secret")
        self._pending_assertions = [
            _PendingAssertion(cid, rp_id, client_data_hash, verified_uv, hmac_input)
            for cid in candidate_ids[1:]]
        try:
            return self._respond(self._build_assertion(
                _PendingAssertion(candidate_ids[0], rp_id, client_data_hash, verified_uv,
                                  hmac_input),
                number_of_credentials=len(candidate_ids) if len(candidate_ids) > 1 else None))
        except _CtapFail as ex:
            return self._error(ex.code)

    def _handle_get_next_assertion(self) -> bytes:
        if not self._pending_assertions:
            return self._error(CtapError.ERR.NOT_ALLOWED)
        pending = self._pending_assertions.pop(0)
        try:
            return self._respond(self._build_assertion(pending))
        except _CtapFail as ex:
            return self._error(ex.code)

    def _build_assertion(self, pending: "_PendingAssertion",
                         number_of_credentials: int = None) -> dict:
        credential = self.credentials[pending.credential_id]
        credential.sign_count += 1
        flags = AuthenticatorData.FLAG.UP
        if pending.verified_uv:
            flags |= AuthenticatorData.FLAG.UV

        response_extensions = None
        if pending.hmac_input is not None:
            key_agreement_cose = pending.hmac_input.get(1)
            salt_enc = pending.hmac_input.get(2)
            salt_auth = pending.hmac_input.get(3)
            shared_secret = self._ecdh_shared_secret(key_agreement_cose)
            protocol = PinProtocolV2()
            expected_auth = protocol.authenticate(shared_secret, salt_enc)
            if not hmac.compare_digest(expected_auth, bytes(salt_auth)):
                raise _CtapFail(CtapError.ERR.INVALID_PARAMETER)
            salts = protocol.decrypt(shared_secret, salt_enc)
            salt1, salt2 = salts[:32], salts[32:64]
            cred_random = (credential.cred_random_uv
                          if pending.verified_uv and not self.single_cred_random
                          else credential.cred_random_no_uv)
            output1 = hmac.new(cred_random, salt1, hashlib.sha256).digest()
            output2 = (hmac.new(cred_random, salt2, hashlib.sha256).digest()
                      if salt2 else b"")
            output_enc = protocol.encrypt(shared_secret, output1 + output2)
            response_extensions = {"hmac-secret": output_enc}
            flags |= AuthenticatorData.FLAG.ED

        auth_data = AuthenticatorData.create(
            hashlib.sha256(pending.rp_id.encode("utf-8")).digest(), flags,
            credential.sign_count, b"", response_extensions)
        signature = credential.private_key.sign(
            bytes(auth_data) + pending.client_data_hash, ec.ECDSA(hashes.SHA256()))
        response = {1: {"type": "public-key", "id": pending.credential_id},
                   2: bytes(auth_data), 3: signature}
        if number_of_credentials is not None:
            response[5] = number_of_credentials
        return response
