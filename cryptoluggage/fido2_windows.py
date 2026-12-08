# -*- coding: utf-8 -*-
"""A FIDO2 key through the Windows WebAuthn API (draft: written without a Windows machine, tested only against the software
authenticator through a stand-in for the Windows client; never run against webauthn.dll).

Why: since Windows 10 1903 a process that is not elevated cannot open FIDO devices as raw HID, so python-fido2's
CtapHidDevice finds no key there. Windows offers the keys to ordinary programs through webauthn.dll (what browsers use),
and python-fido2 wraps it as fido2.client.windows.WindowsClient. That client has the same `get_assertion(options, event)`
and `make_credential(options, event)` as the Fido2Client Fido2Factor already uses, takes the same option dicts, and with
`allow_hmac_secret=True` carries the same `hmacGetSecret` extension with the raw 32-byte salts (it sets the API's
WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG, which stops the API hashing them the way the WebAuthn PRF extension
does). So the keyslot protocol, the salts, the KEK derivation and the credential are the very ones of the HID path: a key
enrolled on Linux opens the same luggage here, and the other way round.

What is different, and handled in fido2_keyslot.py through this device object:
 - Windows, not the program, chooses the key and shows the touch and PIN prompts: there is no device to enumerate, no
   GET_INFO (so no PIN-retry count, no alwaysUv look-up) and no way to offer a PIN from the terminal. The device
   object stands for "whatever key Windows picks", with an information record that says nothing is known.
 - It is used only when the HID path finds no key (elevated processes, and other systems, keep the HID path).
 - The credential is NEVER created through it: a failed assertion must not be able to lead to a makeCredential, which
   would replace the key's cryptoluggage credential (same RP and user id) and orphan every luggage enrolled with it.
   Enrol the key once where HID works (Linux, or an elevated Windows prompt), then use it anywhere.
 - It needs webauthn.dll's API version 4 or later (the version that carries the HMAC-secret salts); with an older one
   Windows would silently drop the salts and the key would give no hmac-secret output (a clean refusal here).

Nothing in this module resets, wipes or re-enrols a key.
"""
import types

from . import hostos

MINIMUM_API_VERSION = 4          # WEBAUTHN_API_VERSION_4: GET_ASSERTION_OPTIONS version 6, which carries pHmacSecretSaltValues

OS_CREATE_REFUSED = ("This key is used through the Windows WebAuthn API, which never creates cryptoluggage's credential "
                     "(that could replace one that already exists on the key and lock out every luggage enrolled with "
                     "it). Enrol the key once on a Linux machine (or from a Windows prompt run as administrator, where the "
                     "program talks to the key directly); after that it opens luggages here.")


class WindowsWebAuthnUnavailable(Exception):
    """The Windows WebAuthn API cannot be used here (not Windows, no webauthn.dll, or too old a version)."""


def api_version() -> int:
    """The version number of this Windows' webauthn.dll (0 if there is none). Windows only."""
    from fido2.client import win_api
    return int(win_api.WEBAUTHN_API_VERSION)


def available() -> bool:
    """Whether the Windows WebAuthn API can carry the hmac-secret salts here."""
    if not hostos.is_windows():
        return False
    try:
        return api_version() >= MINIMUM_API_VERSION
    except Exception:             # no webauthn.dll, or python-fido2's Windows modules failed to load
        return False


def _real_client(collector):
    """python-fido2's WindowsClient: the import loads webauthn.dll, so it happens here and only on Windows."""
    if api_version() < MINIMUM_API_VERSION:
        raise WindowsWebAuthnUnavailable(
            f"This Windows' WebAuthn API is version {api_version()}; the hardware-key keyslot needs {MINIMUM_API_VERSION} "
            "or later (Windows 11). Update Windows, or use a Linux machine for this key.")
    from fido2.client.windows import WindowsClient
    return WindowsClient(collector, allow_hmac_secret=True)


class WindowsWebAuthnDevice:
    """Stands in, in Fido2Factor, for the CTAP device that Windows does not give us. `os_managed` is what the rest of the
    code looks at."""
    os_managed = True
    product_name = "security key (through Windows)"

    def __init__(self, client_factory=None):
        """:param client_factory: callable(collector) -> a client with get_assertion/make_credential (tests replace it)."""
        self._client_factory = client_factory or _real_client
        # What is known about the key: nothing. `options` is empty so that no capability is read from it.
        self.info = types.SimpleNamespace(options={}, extensions=["hmac-secret"], versions=[], aaguid="unknown",
                                          os_managed=True)

    def make_client(self, collector):
        return self._client_factory(collector)


def describe_os_error(error: BaseException) -> str:
    """A Windows error as `0x80090011: <system text>` (the HRESULT in hex, which is what documentation and searches use)."""
    code = getattr(error, "winerror", None)
    text = getattr(error, "strerror", None) or str(error)
    if code is None:
        return text
    return f"0x{code & 0xFFFFFFFF:08X}: {text}"
