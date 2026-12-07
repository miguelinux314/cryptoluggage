#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A stand-in for what cryptoluggage/webui/passkey.js gets from a browser's WebAuthn `prf` extension, at the level of the
payloads the page sends to the local server. It is NOT a browser and does not run the page's code: it only models the
authenticator's observable behaviour (credential ids, a per-credential secret, one secret per user-verification state, the
WebAuthn PRF input hashing) so that the server side can be exercised end to end.

Real-browser (Chrome virtual authenticator, Firefox, Safari) and real-key checks are NOT covered by this: see ROADMAP.md.
"""
import base64
import hashlib
import hmac
import secrets

PRF_DOMAIN = b"WebAuthn PRF\x00"


def b64(data: bytes) -> str:
    return base64.b64encode(bytes(data)).decode("ascii")


class FakeBrowserPasskeys:
    """One authenticator (a platform/synced passkey store, or a security key) as the browser exposes it.

    :param supports_prf: whether the authenticator supports the extension (False models one that does not).
    :param uv: whether it performs user verification when asked (PIN/biometric) - then the PRF is the "with UV" secret.
    :param attachment: "platform" or "cross-platform".
    """

    def __init__(self, supports_prf=True, uv=False, attachment="cross-platform"):
        self.supports_prf = supports_prf
        self.uv = uv
        self.attachment = attachment
        self.credentials = {}                    # credential id -> (secret without UV, secret with UV)

    def create(self):
        """navigator.credentials.create: (credential_id, prf_enabled)."""
        credential_id = secrets.token_bytes(32)
        self.credentials[credential_id] = (secrets.token_bytes(32), secrets.token_bytes(32))
        return credential_id, self.supports_prf

    def get(self, credential_ids, salts_by_credential):
        """navigator.credentials.get with evalByCredential: (used credential id, 32-byte prf first, uv flag)."""
        if not self.supports_prf:
            return None
        for credential_id in credential_ids:
            if credential_id in self.credentials:
                no_uv, with_uv = self.credentials[credential_id]
                secret = with_uv if self.uv else no_uv
                salt = salts_by_credential[credential_id]
                return credential_id, hmac.new(secret, hashlib.sha256(PRF_DOMAIN + salt).digest(),
                                               hashlib.sha256).digest(), self.uv
        return None

    def enrol_payload(self):
        """What the page sends to enrol (create + two assertions): keys.add / luggage.create / first_run 'passkey'."""
        credential_id, enabled = self.create()
        if not enabled:
            raise RuntimeError("prf not enabled")
        salt = secrets.token_bytes(32)
        first = self.get([credential_id], {credential_id: salt})
        second = self.get([credential_id], {credential_id: salt})
        return {"credential_id": b64(credential_id), "salt": b64(salt), "prf": b64(first[1]), "uv": first[2],
                "prf_check": b64(second[1]), "uv_check": second[2], "attachment": self.attachment}

    def unlock_payload(self, public_passkeys):
        """What the page sends to unlock, given the public list (luggage.info / gate state 'passkeys')."""
        ids = [base64.b64decode(item["credential_id"]) for item in public_passkeys]
        salts = {base64.b64decode(item["credential_id"]): base64.b64decode(item["salt"]) for item in public_passkeys}
        found = self.get(ids, salts)
        if found is None:
            return None
        return {"credential_id": b64(found[0]), "prf": b64(found[1])}
