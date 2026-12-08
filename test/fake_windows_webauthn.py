#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A stand-in for python-fido2's WindowsClient (the Windows WebAuthn API), over the software authenticator of
fake_fido2.py, so that the Windows route of Fido2Factor (cryptoluggage/fido2_windows.py) can be run on Linux.

What it keeps of the real thing (read in fido2/client/windows.py and fido2/client/win_api.py of python-fido2 2.2.1, and in
Microsoft's webauthn.h): it is built from a client-data collector and `allow_hmac_secret`; it takes the same option
dicts; `hmacGetSecret` goes through only with allow_hmac_secret, and only with salts of exactly 32 bytes, as raw salts
(the API flag that stops it hashing them); on an API older than version 4 the salts are dropped and the result has no
hmac-secret output; every API failure arrives as ClientError OTHER_ERROR with an OSError that has a `winerror`.
What it cannot show: that webauthn.dll does any of this. Only a Windows run can.

The key behind it is a FakeCtap2Device, driven by a real Fido2Client without any interaction of ours: the "operating
system" does the prompting, here a PIN given at construction."""
from fido2.client import ClientError, DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.ctap import CtapError
from fido2.ctap2.extensions import HmacSecretExtension

NTE_NOT_FOUND = 0x80090011
ERROR_CANCELLED = 0x800704C7


class WindowsError_(OSError):
    """An OSError as ctypes raises it on Windows, with the HRESULT in .winerror."""

    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.winerror = code
        self.strerror = text


class _WindowsPrompt(UserInteraction):
    """Windows' own PIN dialog, played."""

    def __init__(self, pin):
        self.pin = pin

    def prompt_up(self):
        pass

    def request_pin(self, permissions, rp_id):
        return self.pin

    def request_uv(self, permissions, rp_id):
        return False


class FakeWindowsClient:
    def __init__(self, collector, key, allow_hmac_secret=False, api_version=9, pin=None):
        self.key, self.allow_hmac_secret, self.api_version = key, allow_hmac_secret, api_version
        self.collector = collector
        self._client = Fido2Client(key, collector, _WindowsPrompt(pin), extensions=[HmacSecretExtension(allow_hmac_secret=True)])
        self.assertions = []                # the options of every get_assertion, as received
        self.credential_creations = []      # the options of every make_credential (a test asserts there are none)

    def get_assertion(self, options, event=None):
        self.assertions.append(options)
        extensions = dict(options.get("extensions") or {})
        salts = extensions.get("hmacGetSecret")
        if salts is not None:
            if not self.allow_hmac_secret or self.api_version < 4:
                extensions.pop("hmacGetSecret")             # the real client leaves it out: no hmac-secret output
            else:
                for name in ("salt1", "salt2"):
                    if name in salts and len(salts[name]) != 32:
                        raise ClientError.ERR.OTHER_ERROR(WindowsError_(0x80090027, "The parameter is incorrect."))
        try:
            return self._client.get_assertion({**options, "extensions": extensions}, event)
        except ClientError as ex:
            cause = getattr(ex, "cause", None)
            if getattr(cause, "code", None) == CtapError.ERR.NO_CREDENTIALS or ex.code == ClientError.ERR.DEVICE_INELIGIBLE:
                raise ClientError.ERR.OTHER_ERROR(WindowsError_(NTE_NOT_FOUND, "Cannot find object or property.")) from ex
            if ex.code == ClientError.ERR.TIMEOUT:
                raise ClientError.ERR.OTHER_ERROR(WindowsError_(ERROR_CANCELLED, "The operation was canceled by the user.")) from ex
            raise ClientError.ERR.OTHER_ERROR(WindowsError_(0x80090020, f"{ex.code.name}")) from ex

    def make_credential(self, options, event=None):
        self.credential_creations.append(options)
        return self._client.make_credential(options, event)


def windows_device(key, pin=None, api_version=9, clients=None):
    """A WindowsWebAuthnDevice whose client is a FakeWindowsClient over `key`; the clients made go in `clients`."""
    from cryptoluggage.fido2_windows import WindowsWebAuthnDevice

    def make(collector):
        client = FakeWindowsClient(collector, key, allow_hmac_secret=True, api_version=api_version, pin=pin)
        if clients is not None:
            clients.append(client)
        return client
    return WindowsWebAuthnDevice(client_factory=make)
