#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The FIDO2 hardware-key keyslot (ROADMAP.md's "Hardware-key-backed master secret" item,
Workstream C - "FIDO2 keyslot"). See that section for the full design this module
implements: the credential model, the enrollment discovery rule, the exact salt/KEK/
device_id derivation, and the touch-only UV policy (revised 2026-09-16/2026-09-18 - the
later revision bullets in ROADMAP.md are authoritative over the section's own opening text).

The `fido2` package (a plain dependency since cryptoluggage >= 4.0.0 - see pyproject.toml)
is still only ever imported lazily, inside _require_fido2() or a function body - never at
this module's top level - so that:
  - a missing/broken/wrong-major `fido2` install produces one clear message the first time
    it actually matters, not a raw ImportError from an arbitrary stack frame;
  - `luggage.py` can import Fido2Interaction/Fido2Factor from this module (to type CLI/API
    parameters, build error messages, etc.) without that alone triggering any `fido2`
    import or device I/O - only actually constructing/using a Fido2Factor does.

Correction applied in this implementation (see the task that produced it): AEADKeyslotFactor's
kek() contract returns exactly one KEK (bytes) - LuggageAEAD requires exactly 32 bytes.
Fido2Factor's device may legitimately hold more than one cryptoluggage-style resident
credential (an edge case - see the credential model note below), yielding more than one
KEK candidate from a single touch. Rather than bending AEADKeyslotFactor's shared contract,
Fido2Factor overrides wrap()/unwrap() itself: wrap() uses the first candidate (there is only
ever one at enrollment time), unwrap() tries every candidate in turn.
"""
import contextlib
import hashlib
import hmac
import os
import secrets
import signal
import threading
from collections import namedtuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import hostos
from .luggage import (AEADKeyslotFactor, BadPasswordOrCorruptedException, KeyslotError,
                       KeyslotFactor, LuggageAEAD, _keyslot_wrap_aad)

FIDO2_SLOT_TYPE = "fido2"

# Permanent constants (ROADMAP.md): never change once anything is enrolled - changing any
# of these orphans every enrolled key with no migration path.
FIDO2_RP_ID = "cryptoluggage"
FIDO2_USER_ID = b"cryptoluggage"
FIDO2_ORIGIN = "https://cryptoluggage.invalid"

_FIDO2_KEK_SALT_DOMAIN = b"cryptoluggage-fido2-kek-salt-v1\x00"
_FIDO2_DEVID_SALT_DOMAIN = b"cryptoluggage-fido2-device-id-salt-v1"
_FIDO2_KEK_INFO = b"cryptoluggage-fido2-kek-v1"
_FIDO2_DEVID_DISPLAY = b"cryptoluggage-fido2-device-id-display-v1"

DEFAULT_UNLOCK_TIMEOUT_MS = 30_000
DEFAULT_ENROLL_TIMEOUT_MS = 90_000


def unlock_timeout_ms() -> int:
    """The touch-wait deadline for an unlock: DEFAULT_UNLOCK_TIMEOUT_MS unless the
    CRYPTOLUGGAGE_FIDO2_TIMEOUT environment variable (seconds) overrides it (ROADMAP.md);
    an unparsable/non-positive value falls back to the default rather than raising."""
    raw = os.environ.get("CRYPTOLUGGAGE_FIDO2_TIMEOUT")
    if raw:
        try:
            seconds = float(raw)
            if seconds > 0:
                return int(seconds * 1000)
        except ValueError:
            pass
    return DEFAULT_UNLOCK_TIMEOUT_MS


class Fido2NotAvailableError(Exception):
    """The `fido2` package is missing, or an incompatible major version."""


class Fido2NoCredentialError(KeyslotError):
    """This device answered, but holds no cryptoluggage-shaped resident credential (CTAP
    NO_CREDENTIALS on a discovery/KEK assertion). An ordinary, expected outcome both for an
    unrelated device during `cl open`'s trial and for `key add --fido2-nopin|--fido2-pin`'s own discovery step
    (see enroll_or_reuse_credential) - callers that care about the distinction catch this
    specifically; everyone else can treat it like any other KeyslotError."""


def _require_fido2():
    """Import and return the `fido2` top-level package, or raise Fido2NotAvailableError -
    never a raw ImportError - if it is missing or the wrong major version. Every other
    function in this module that touches the `fido2` package calls this first."""
    try:
        import fido2
        import fido2.client     # reads a data file of the package: a build without it cannot use any key
    except (ImportError, OSError) as ex:
        raise Fido2NotAvailableError(
            f"The 'fido2' package is not installed or is incomplete ({ex}). It is a normal (non-optional) "
            "dependency of cryptoluggage >= 4.0.0 - 'pip install \"fido2>=2.0,<3\"', or "
            "reinstall cryptoluggage, to restore hardware-key support.") from ex
    # fido2's own top-level package exposes no __version__ attribute - ask the installed
    # distribution's metadata instead (the same thing `pip show fido2` reads).
    try:
        import importlib.metadata
        installed_version = importlib.metadata.version("fido2")
        major = int(installed_version.split(".")[0])
    except (importlib.metadata.PackageNotFoundError, ValueError, IndexError):
        installed_version, major = "unknown", None
    if major != 2:
        raise Fido2NotAvailableError(
            f"The installed 'fido2' package is version {installed_version}, but "
            f"cryptoluggage needs fido2>=2.0,<3. Hardware-key support is unavailable until "
            f"this is corrected.")
    return fido2


# --- Salts / KEK / device_id derivation (exact, pinned - see ROADMAP.md) --------------------

def _kek_salt(luggage_id: str) -> bytes:
    """hmac-secret salt1 for luggage_id: this is what makes output1 (and therefore the
    derived KEK) differ per Luggage, even though the credential - and its CredRandom - is
    shared by every Luggage this device is ever enrolled into."""
    return hashlib.sha256(_FIDO2_KEK_SALT_DOMAIN + (luggage_id or "").encode("utf-8")).digest()


def _device_id_salt() -> bytes:
    """hmac-secret salt2: constant, so output2 - and therefore device_id - is the same
    for every Luggage this device ever touches, a stable device fingerprint."""
    return hashlib.sha256(_FIDO2_DEVID_SALT_DOMAIN).digest()


def _derive_kek(output1: bytes, luggage_id: str) -> bytes:
    """No device-produced value is ever used directly as an AES key - HKDF, domain-separated
    by luggage_id, stands between output1 and the actual key-encryption key."""
    return HKDF(algorithm=hashes.SHA256(), length=LuggageAEAD.key_length_bytes, salt=None,
                info=_FIDO2_KEK_INFO + (luggage_id or "").encode("utf-8")).derive(output1)


def _derive_device_id(output2: bytes) -> str:
    """A hash of output2, never raw PRF output, even though this is only ever stored inside
    the encrypted label."""
    return hashlib.sha256(_FIDO2_DEVID_DISPLAY + output2).hexdigest()[:16]


def _classify_uv_capability(info) -> str:
    """One of "none" / "unconfigured" / "active" - the enrollment-time warning
    classification (ROADMAP.md, 2026-09-18 session), read straight off the no-touch
    GET_INFO response key add --fido2 already has to make. "unknown" when there is none to read (a key used through the
    Windows WebAuthn API, see fido2_windows.py)."""
    if getattr(info, "os_managed", False):
        return "unknown"
    has_pin_capability = "clientPin" in info.options
    has_uv_capability = "uv" in info.options
    if not has_pin_capability and not has_uv_capability:
        return "none"
    pin_configured = bool(info.options.get("clientPin"))
    uv_configured = bool(info.options.get("uv"))
    always_uv = bool(info.options.get("alwaysUv"))
    if pin_configured or uv_configured or always_uv:
        return "active"
    return "unconfigured"


_UV_CAPABILITY_MESSAGES = {
    "none": "no PIN or biometric, touch-only.",
    "unconfigured": "no PIN set, touch-only. A PIN set later does not affect it; turning on Always UV would.",
    "active": "a PIN or biometric is set (a touch-only slot does not use it).",
    "unknown": "Windows does not tell whether it has a PIN; Windows shows its own prompts.",
}


def uv_capability_message(uv_capability: str) -> str:
    """The enrollment-time warning/reassurance text for one of the three GET_INFO-derived
    uv_capability classifications - shared by key add --fido2's confirmation prompt and any
    later post-check failure that wants to reference what the user was already told."""
    return _UV_CAPABILITY_MESSAGES.get(uv_capability, "this key's PIN/biometric capability "
                                       "could not be classified.")


class Fido2Interaction:
    """Injectable PIN/UV interaction for a Fido2Factor.

    Duck-type compatible with fido2.client.UserInteraction (prompt_up/request_pin/
    request_uv) without inheriting from it - this class must stay constructible without
    the `fido2` package ever being imported, so that constructing a Fido2Factor with no
    interaction (the library-caller default) never touches `fido2` either.

    Under cryptoluggage's touch-only policy, request_pin/request_uv are reached only on an
    `alwaysUv` key, or a key that already has its own PIN/biometric configured (see
    ROADMAP.md's UV/PIN policy). The default here - used whenever nothing is injected -
    never prompts and never blocks: a library/API caller must never be silently blocked on
    an invisible PIN prompt. Only the CLI/TUI ever injects a real one.

    One object is used by every factor of one operation. An operation is one open of a Luggage, one enrolment
    (enroll_or_reuse_credential, enrol_credential) or one look-up (Luggage.find_keyslot_for_factor; a factor made with
    after= continues the look-up of that earlier factor). The same object may be used again for the next operation, but
    not by two operations at the same time. What stops the factors of an operation from offering a rejected PIN again is
    the PinAttempts they share, so it does not matter what this object can hold.
    """

    # Set by any factor when the key rejects a PIN, for callers to read; a factor that was made separately over the same
    # object also obeys it (it would cost one of the key's few retries to offer a PIN again). It stays set after the
    # operation ends, until the next one starts (start_pin_attempts).
    pin_rejected = False

    def prompt_up(self) -> None:
        """Called when the authenticator is awaiting a touch. No-op by default."""

    def request_pin(self, permissions, rp_id):
        """Return a PIN, or None/empty to refuse. Always refuses by default."""
        return None

    def request_uv(self, permissions, rp_id) -> bool:
        """Return True to allow a built-in UV (biometric) prompt. Always refuses by
        default."""
        return False


class PinAttempts:
    """What one operation (see Fido2Interaction) knows about the security key's PIN: whether the key has rejected one.
    Every factor of the operation holds the same instance, FIDO2 and passkey alike: whoever starts an open makes it and
    hands it to them (Fido2Factor's pin_attempts=), and a factor made with after= takes that of the earlier one. It is
    apart from the interaction, which is the caller's object and may not take attributes."""
    __slots__ = ("rejected",)

    def __init__(self):
        self.rejected = False


_Candidate = namedtuple("_Candidate", ["output1", "output2", "uv"])

_PIN_REJECTION_CODES = ("PIN_INVALID", "PIN_AUTH_INVALID", "PIN_BLOCKED", "PIN_AUTH_BLOCKED")


def _set_pin_rejected(interaction, rejected: bool) -> None:
    """The only writer of Fido2Interaction.pin_rejected. An interaction is duck-typed: one that cannot take the attribute
    must not turn the start of an operation, or the report of a rejected PIN, into an AttributeError. (The factors of
    an operation do not depend on the attribute: they share a PinAttempts.)"""
    try:
        interaction.pin_rejected = rejected
    except (AttributeError, TypeError):
        pass


def start_pin_attempts(interaction) -> None:
    """A new operation (see Fido2Interaction) begins with this interaction: forget a PIN rejection recorded by an earlier
    one."""
    if interaction is not None:
        _set_pin_rejected(interaction, False)


class _Cancellation:
    """What cancellable() yields: the threading.Event to hand a blocking FIDO2 call as its
    `event=` argument, plus the one fact the SIGINT handler alone can record - whether the
    user cancelled. A cancelled wait and an expired deadline both surface from fido2 as the
    same ClientError.ERR.TIMEOUT, so this flag is the only way to tell them apart."""

    def __init__(self, timeout_ms: int):
        self.event = threading.Event()
        self.timeout_ms = timeout_ms
        self.interrupts = 0

    @property
    def cancelled(self) -> bool:
        return self.interrupts > 0

    def describe_timeout(self) -> str:
        """The human-readable reason for a ClientError.ERR.TIMEOUT seen inside this
        context: cancelled by the user, or the deadline expired."""
        if self.cancelled:
            return "cancelled (Ctrl-C) while waiting for a touch"
        return f"no touch within {self.timeout_ms / 1000:g}s"


@contextlib.contextmanager
def cancellable(timeout_ms: int):
    """A _Cancellation whose .event a blocking FIDO2 call can be handed as its `event=`
    argument, tied to SIGINT: the first Ctrl-C during the wait sets the event (fido2 treats
    this as a clean cancellation) and records it in .interrupts, a second Ctrl-C re-raises
    KeyboardInterrupt immediately, matching the TPM workstream's own cancellation pattern.
    A no-op (no signal handler installed) off the main thread, where signal.signal() would
    raise. The previous SIGINT handler is always restored on exit.

    fido2.client.Fido2Client itself starts a Timer against this same event when the
    options dict's "timeout" (ms) is set, so passing timeout_ms through there too is what
    actually enforces the deadline - this context manager only wires up cancellation.
    """
    cancellation = _Cancellation(timeout_ms)

    def handler(signum, frame):
        cancellation.interrupts += 1
        if cancellation.interrupts >= 2:
            raise KeyboardInterrupt()
        cancellation.event.set()

    on_main_thread = threading.current_thread() is threading.main_thread()
    old_handler = None
    if on_main_thread:
        try:
            old_handler = signal.signal(signal.SIGINT, handler)
        except (ValueError, RuntimeError):
            on_main_thread = False
    try:
        yield cancellation
    finally:
        if on_main_thread and old_handler is not None:
            signal.signal(signal.SIGINT, old_handler)


def _describe_client_error(ex, cancellation: "_Cancellation" = None) -> str:
    """One line naming a fido2 ClientError precisely enough to act on: the outer code, plus
    the CTAP cause code when there is one (ClientError folds PIN_INVALID, PIN_BLOCKED,
    PUAT_REQUIRED, ... all into BAD_REQUEST, and both a cancelled wait and an expired
    deadline into TIMEOUT - neither of which is actionable on its own). Nothing here is
    secret: error-code names and a fixed message only, never a PIN or key material."""
    from fido2.client import ClientError
    from fido2.ctap import CtapError
    code_name = ex.code.name
    cause = getattr(ex, "cause", None)
    if ex.code == ClientError.ERR.TIMEOUT and cancellation is not None:
        return f"{code_name}: {cancellation.describe_timeout()}"
    if isinstance(cause, CtapError):
        return f"{code_name} ({cause.code.name})"
    if isinstance(cause, OSError):
        from . import fido2_windows              # the Windows WebAuthn API reports its failures as OS errors
        return f"{code_name} (Windows error {fido2_windows.describe_os_error(cause)})"
    if isinstance(cause, str) and cause:
        # e.g. PinRequiredError("PIN required but not provided"), or
        # CONFIGURATION_UNSUPPORTED("User verification not configured/supported").
        return f"{code_name} ({cause})"
    return code_name


class Fido2Factor(AEADKeyslotFactor):
    """The FIDO2 hardware-key keyslot factor - see this module's own docstring and
    ROADMAP.md for the full design.

    Caching contract: this instance performs at most one getAssertion per luggage_id for
    its whole lifetime - every wrap()/unwrap() call, device_id(), and label_extra() for
    that luggage_id read the one cached result. A caller needing a genuinely fresh touch
    must construct a NEW Fido2Factor instance.
    """
    slot_type = FIDO2_SLOT_TYPE

    def __init__(self, interaction: "Fido2Interaction" = None, device=None,
                 timeout_ms: int = None,
                 allow_low_pin_retries: bool = False, device_source=None,
                 uv: str = "discouraged", after: "Fido2Factor" = None, race: bool = False,
                 pin_attempts: "PinAttempts" = None):
        """
        :param interaction: a Fido2Interaction (or duck-type-compatible object). Defaults to
          a silent, refusing Fido2Interaction() - see its docstring.
        :param device: an already-resolved fido2 CtapDevice to use, skipping enumeration; or a list of
          devices (what `device()` returns when `race` found several) to be raced by touch.
        :param race: when more than one key is connected, wait for a touch on ANY of them (touch-only
          opening, never enrolment) instead of refusing: see `_race_assert`. Never with a PIN: a PIN
          offered to several keys would count as a wrong guess on all but one.
        :param timeout_ms: deadline for a blocking touch-wait (enrollment should pass a
          longer one - see DEFAULT_ENROLL_TIMEOUT_MS). None means unlock_timeout_ms() -
          DEFAULT_UNLOCK_TIMEOUT_MS, or the CRYPTOLUGGAGE_FIDO2_TIMEOUT override.
        :param allow_low_pin_retries: bypass the CLI's PIN-retry-budget gate (an explicit
          `cl open --fido2`/`key add --fido2`, never the automatic `cl open` attempt).
        :param device_source: callable returning an iterable of candidate CtapDevices -
          test injection point. Defaults to real hidraw enumeration (lazy fido2 import).
        :param uv: the userVerification this factor asks for, for the whole of its life:
          "discouraged" (touch only: the user-facing `fido2-nopin` kind) or "required" (touch +
          the key's PIN: `fido2-pin`). A CTAP 2.1 key keeps a separate hmac-secret secret per
          state, so the two kinds open different slots of the same credential. Opening a Luggage
          tries a "discouraged" factor first and a "required" one second (see Luggage._open).
        :param after: the factor tried before this one in the same open. If it ended on a PIN
          rejection, this one refuses to run, so a wrong PIN is never offered twice (each offer
          costs one of the key's few PIN retries).
        :param pin_attempts: the PinAttempts of the operation this factor is part of, the same
          instance for all its factors. None: that of `after`, else one of its own.
        """
        super().__init__()
        self._assertion_failures = {}    # (luggage_id, uv) -> (exception class, message): never asked twice
        self.after = after               # the earlier-mode factor of the same open (see below)
        self.pin_rejected = False        # the key rejected a PIN offered by this factor
        if pin_attempts is None:
            pin_attempts = after.pin_attempts if after is not None else PinAttempts()
        self.pin_attempts = pin_attempts
        if uv not in ("discouraged", "required"):
            raise ValueError(f"uv must be 'discouraged' or 'required', got {uv!r}")
        self.uv = uv
        self.interaction = interaction if interaction is not None else Fido2Interaction()
        self.timeout_ms = timeout_ms if timeout_ms is not None else unlock_timeout_ms()
        self.allow_low_pin_retries = allow_low_pin_retries
        self._device_source = device_source
        self.race = race
        self._race_devices = None        # several keys to be raced by touch (see _race_assert)
        if isinstance(device, (list, tuple)):
            device = list(device)
            if len(device) > 1:
                self._race_devices = device
            device = device[0] if device else None
        self._device = device
        self._client_obj = None
        self._info_obj = None
        self._assertion_cache = {}       # luggage_id -> list[_Candidate]
        self._luggage_id = None          # set by wrap()/unwrap() - see device_id()
        self._enrollment_uv = None       # the uv flag observed on the candidate wrap() used
        self.creating = False            # True once enrolment has to mint a fresh credential (an extra touch)
        self._last_unwrap_uv = {}        # slot_id -> uv flag observed for the winning candidate
        self.last_error = None
        self.product_name = None

    # --- device / client plumbing ------------------------------------------------------

    def _resolve_device(self):
        if self._device is not None:
            if self.product_name is None:
                self.product_name = getattr(self._device, "product_name", None)
            return self._device
        source = self._device_source
        if source is None:
            def source():
                _require_fido2()
                from fido2.hid import CtapHidDevice
                found = list(CtapHidDevice.list_devices())
                if not found and hostos.is_windows():
                    # Windows keeps FIDO devices from programs that are not elevated: they cannot be listed, so
                    # Windows' own WebAuthn API (which shows its own prompts) is what is left (fido2_windows.py).
                    from . import fido2_windows
                    if fido2_windows.available():
                        return [fido2_windows.WindowsWebAuthnDevice()]
                return found
        devices = list(source())
        if not devices:
            self.last_error = "no FIDO2 security key found"
            raise KeyslotError("No FIDO2 security key found.")
        if len(devices) > 1 and self.race and self.uv == "discouraged":
            # Raced by touch once the Luggage is known (see _race_assert); the first one answers the touch-free
            # questions (GET_INFO) meanwhile.
            self._race_devices = devices
            self._device = devices[0]
            self.product_name = getattr(self._device, "product_name", None)
            return self._device
        if len(devices) > 1:
            self.last_error = f"{len(devices)} FIDO2 security keys connected at once - refusing to guess"
            raise KeyslotError(
                f"{len(devices)} FIDO2 security keys are connected at once. Unplug all but "
                f"the one you mean, or pass --fido2-device, and try again - trying each in "
                f"turn would offer the same PIN to a different key, which that key would "
                f"record as a wrong guess.")
        self._device = devices[0]
        self.product_name = getattr(self._device, "product_name", None)
        return self._device

    def device(self):
        """The one CtapDevice this factor uses - resolving (enumerating, and refusing on
        zero or more than one) on first use, then fixed for this instance's lifetime. A
        caller that has already gated on this factor (e.g. `cl open`'s device-count and
        PIN-retry gates) should hand the SAME object to the Luggage open that follows
        (Luggage(fido2_device=...)), so no second enumeration can resolve to a different
        key than the one just checked."""
        found = self._resolve_device()
        return list(self._race_devices) if self._race_devices else found

    def _client(self):
        if self._client_obj is not None:
            return self._client_obj
        _require_fido2()
        from fido2.client import Fido2Client, ClientError, DefaultClientDataCollector
        from fido2.ctap2.extensions import HmacSecretExtension
        device = self._resolve_device()
        if getattr(device, "os_managed", False):
            return self._os_client(device)
        try:
            client = Fido2Client(
                device,
                DefaultClientDataCollector(
                    origin=FIDO2_ORIGIN,
                    verify=lambda rp_id, origin: rp_id == FIDO2_RP_ID and origin == FIDO2_ORIGIN),
                self.interaction,
                extensions=[HmacSecretExtension(allow_hmac_secret=True)])
        except ClientError as ex:
            raise KeyslotError(f"Could not talk to this FIDO2 device: {ex}") from ex
        self._client_obj = client
        self._info_obj = client.info
        return client

    def _os_client(self, device):
        """The client of a key used through the Windows WebAuthn API: the same collector (so the same RP ID and origin in
        the signed client data), no PIN interaction (Windows asks)."""
        from . import fido2_windows
        from fido2.client import DefaultClientDataCollector
        try:
            client = device.make_client(DefaultClientDataCollector(
                origin=FIDO2_ORIGIN,
                verify=lambda rp_id, origin: rp_id == FIDO2_RP_ID and origin == FIDO2_ORIGIN))
        except fido2_windows.WindowsWebAuthnUnavailable as ex:
            self.last_error = str(ex)
            raise KeyslotError(str(ex)) from ex
        self._client_obj = client
        self._info_obj = device.info
        return client

    def info(self):
        """This device's cached GET_INFO response (no touch)."""
        self._client()
        return self._info_obj

    @property
    def os_managed(self) -> bool:
        """Whether the key is used through the operating system's own WebAuthn prompts (Windows without HID access):
        there is no PIN to offer from here, no PIN-retry count to read, and a credential is never created. Meaningful
        once the device has been resolved (after info())."""
        return bool(getattr(self._device, "os_managed", False))

    def uv_capability(self) -> str:
        return _classify_uv_capability(self.info())

    def pin_retries(self):
        """(retries, power_cycle_state) if this device has a PIN configured, else None (no
        touch either way - GET_INFO plus, if a PIN is configured, a getPinRetries call)."""
        info = self.info()
        if self._race_devices:           # touch-only race: no PIN is ever offered, whatever key answers
            return None
        if "clientPin" not in info.options or not info.options.get("clientPin"):
            return None
        _require_fido2()
        from fido2.ctap2 import Ctap2
        from fido2.ctap2.pin import ClientPin
        ctap2 = Ctap2(self._resolve_device())
        return ClientPin(ctap2).get_pin_retries()

    # --- assertion cache -----------------------------------------------------------------

    def _pin_may_be_offered(self, uv: str) -> bool:
        """Whether an assertion asking for `uv` can offer the key a PIN: anything but touch-only, and touch-only too on a
        key that always verifies the user (alwaysUv)."""
        return uv != "discouraged" or bool(self.info().options.get("alwaysUv"))

    def _refuse_after_rejected_pin(self, uv: str) -> None:
        """Raise KeyslotError instead of offering a PIN to a key that has just rejected one, whichever factor of the same
        operation (they share `pin_attempts`) offered it. A touch-only assertion may still go on."""
        rejected = self.pin_attempts.rejected or getattr(self.interaction, "pin_rejected", False)
        if (self.after is not None and self.after.pin_rejected) or (rejected and self._pin_may_be_offered(uv)):
            raise KeyslotError("The key rejected the PIN; not trying again.")

    def _note_pin_rejection(self, detail) -> None:
        """If `detail` (the text of a ClientError, see _describe_client_error) says the key rejected the PIN, record it
        for every factor of the operation, show it on the interaction and drop the interaction's remembered PIN."""
        if not any(name in str(detail) for name in _PIN_REJECTION_CODES):
            return
        self.pin_rejected = True
        self.pin_attempts.rejected = True
        _set_pin_rejected(self.interaction, True)
        forget_pin = getattr(self.interaction, "reject_pin", None)
        if forget_pin is not None:
            forget_pin()

    def _assert_cached(self, luggage_id):
        """The key's answer for luggage_id, asked for at most once: a failure is remembered like an answer, and raised
        again without touching the key. The caller tries every keyslot in turn, so asking again would offer the same
        wrong PIN once per slot (or wait for the same missing touch once per slot)."""
        if luggage_id in self._assertion_cache:
            return self._assertion_cache[luggage_id]
        key = (luggage_id, self.uv)
        if key in self._assertion_failures:
            kind, message = self._assertion_failures[key]
            raise kind(message)
        try:
            return self._assert_uncached(luggage_id)
        except Exception as ex:
            self._assertion_failures[key] = (type(ex) if isinstance(ex, KeyslotError) else KeyslotError, str(ex))
            raise

    def _assert_uncached(self, luggage_id):
        _require_fido2()
        from fido2.client import ClientError
        from fido2.ctap import CtapError
        try:
            self._refuse_after_rejected_pin(self.uv)
        except KeyslotError:
            self.last_error = "the key rejected the PIN just now - not offering it again"
            raise
        options = {
            "rpId": FIDO2_RP_ID,
            "challenge": secrets.token_bytes(32),
            "userVerification": self.uv,
            "timeout": self.timeout_ms,
            "extensions": {"hmacGetSecret": {
                "salt1": _kek_salt(luggage_id), "salt2": _device_id_salt()}},
        }
        if self._race_devices and self.uv != "discouraged":
            # The earlier (touch-only) factor of the same open already raced: its failure is the real cause, so keep it.
            earlier = getattr(self.after, "last_error", None)
            self.last_error = earlier or f"{len(self._race_devices)} FIDO2 security keys connected at once - refusing to guess"
            raise KeyslotError(
                f"{len(self._race_devices)} FIDO2 security keys are connected at once and this one asks for a PIN: "
                f"unplug all but the one you mean, or pass --fido2-device (a PIN offered to a different key would be "
                f"recorded as a wrong guess).")
        if self._race_devices:
            selection = self._race_assert(options)
        else:
            client = self._client()
            try:
                with cancellable(self.timeout_ms) as cancellation:
                    selection = client.get_assertion(options, event=cancellation.event)
            except ClientError as ex:
                self._raise_for_client_error(ex, cancellation)

        assertions = selection.get_assertions()
        candidates = []
        for index, assertion in enumerate(assertions):
            response = selection.get_response(index)
            # Attribute access (not .get("hmacGetSecret")) - the dict-style Mapping access
            # on AuthenticationExtensionsClientOutputs websafe-base64-encodes every bytes
            # value (JSON-friendly form); the attribute returns the rich
            # HMACGetSecretOutput with real bytes .output1/.output2.
            hmac_output = response.client_extension_results.hmacGetSecret
            if hmac_output is None:
                # Fido2Client silently falls back to a CTAP1 backend on a U2F-only key,
                # which returns no extension output at all - must not be misread as "wrong
                # device" (a KeyslotError, tried-and-skipped) rather than this explicit
                # refusal.
                self.last_error = "this key returned no hmac-secret output (U2F-only key?)"
                raise KeyslotError(
                    "This device returned no hmac-secret output for its cryptoluggage "
                    "credential - it may be a U2F-only key that cryptoluggage cannot use "
                    "as a FIDO2 keyslot.")
            candidates.append(_Candidate(
                output1=hmac_output.output1, output2=hmac_output.output2,
                uv=assertion.auth_data.is_user_verified()))
        if not candidates:
            self.last_error = "this key holds no cryptoluggage credential"
            raise Fido2NoCredentialError("This device holds no cryptoluggage credential.")
        self._assertion_cache[luggage_id] = candidates
        self.last_error = None
        return candidates

    def _raise_for_client_error(self, ex, cancellation):
        """Turn a ClientError from a getAssertion into this module's exceptions (always raises)."""
        from fido2.client import ClientError
        from fido2.ctap import CtapError
        cause = getattr(ex, "cause", None)
        if (ex.code == ClientError.ERR.DEVICE_INELIGIBLE
                and getattr(cause, "code", None) == CtapError.ERR.NO_CREDENTIALS):
            self.last_error = "this key holds no cryptoluggage credential"
            raise Fido2NoCredentialError(
                "This device holds no cryptoluggage credential.") from ex
        detail = _describe_client_error(ex, cancellation)
        self.last_error = f"{type(ex).__name__}: {detail}"
        self._note_pin_rejection(detail)
        raise KeyslotError(f"FIDO2 assertion failed: {detail}") from ex

    def _race_assert(self, options):
        """Several keys are connected and the opening is touch-only: wait for a touch on ANY of them, each key in its
        own thread, and once one answers cancel the waits on the others. Never offers a PIN (a PIN given to every key
        would count as a wrong guess on all but one), so a key that asks for one just fails. The key that answered
        becomes this factor's device, and its answer is returned like a single key's."""
        _require_fido2()
        from fido2.client import ClientError, Fido2Client, DefaultClientDataCollector
        from fido2.ctap2.extensions import HmacSecretExtension
        outer = self.interaction

        class _OneTouchPrompt:
            """Prompts for the touch once however many keys wait; never gives a PIN or a built-in UV."""
            def __init__(self):
                self._lock = threading.Lock()
                self._prompted = False

            def prompt_up(self):
                with self._lock:
                    first, self._prompted = not self._prompted, True
                if first:
                    outer.prompt_up()

            def request_pin(self, permissions, rp_id):
                return None

            def request_uv(self, permissions, rp_id):
                return False

        interaction = _OneTouchPrompt()
        devices = list(self._race_devices)
        outcomes = [None] * len(devices)
        lock = threading.Lock()
        winner = []

        with cancellable(self.timeout_ms) as cancellation:
            def wait_on(index, device):
                try:
                    client = Fido2Client(
                        device,
                        DefaultClientDataCollector(
                            origin=FIDO2_ORIGIN,
                            verify=lambda rp_id, origin: rp_id == FIDO2_RP_ID and origin == FIDO2_ORIGIN),
                        interaction, extensions=[HmacSecretExtension(allow_hmac_secret=True)])
                    selection = client.get_assertion(options, event=cancellation.event)
                    outcome = ("ok", client, selection)
                except BaseException as ex:       # a thread must always report: the main one is waiting
                    outcome = ("error", ex)
                with lock:
                    outcomes[index] = outcome
                    if outcome[0] == "ok" and not winner:
                        winner.append(index)
                        cancellation.event.set()    # the others stop waiting

            threads = [threading.Thread(target=wait_on, args=(i, d), daemon=True) for i, d in enumerate(devices)]
            try:
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
            finally:
                cancellation.event.set()    # whatever ended the wait (a second Ctrl-C included), no key keeps waiting
        if winner:
            _, client, selection = outcomes[winner[0]]
            self._device = devices[winner[0]]
            self.product_name = getattr(self._device, "product_name", None)
            self._client_obj = client
            self._info_obj = client.info
            self._race_devices = None        # settled: this is the key now
            return selection
        errors = [o[1] for o in outcomes if o is not None and o[0] == "error"]
        for ex in errors:                    # prefer a real failure over "holds no credential"
            if isinstance(ex, ClientError) and not (
                    ex.code == ClientError.ERR.DEVICE_INELIGIBLE):
                self._raise_for_client_error(ex, cancellation)
        for ex in errors:
            if not isinstance(ex, ClientError):
                self.last_error = f"{type(ex).__name__}: {ex}"
                raise KeyslotError(f"Could not talk to a FIDO2 device: {ex}") from ex
        for ex in errors:
            if isinstance(ex, ClientError):
                self._raise_for_client_error(ex, cancellation)
        self.last_error = "no key answered"
        raise KeyslotError(f"Could not talk to the FIDO2 devices: {errors[0] if errors else 'no answer'}")

    def _candidate_keks(self, luggage_id, slot_params: dict):
        if slot_params:
            raise KeyslotError("A FIDO2 keyslot never has slot parameters.")
        candidates = self._assert_cached(luggage_id)
        return [(_derive_kek(c.output1, luggage_id), c) for c in candidates]

    # --- KeyslotFactor / AEADKeyslotFactor contract ---------------------------------------

    def kek(self, luggage_id, slot_params: dict) -> bytes:
        # Not used - see this module's docstring: Fido2Factor overrides wrap()/unwrap()
        # directly instead, since it may need to try more than one candidate KEK from a
        # single touch (a device holding more than one cryptoluggage-shaped resident
        # credential). Kept only so this class still looks like an AEADKeyslotFactor to a
        # reader expecting the usual shape.
        raise NotImplementedError(
            "Fido2Factor overrides wrap()/unwrap() directly - kek() is never called.")

    def new_slot_params(self) -> dict:
        return {}

    def _refuse_to_race(self):
        """Enrolment is never raced: it must be told which key it is for."""
        if self._race_devices:
            raise KeyslotError(f"{len(self._race_devices)} FIDO2 security keys are connected at once: enrolling needs "
                               f"exactly one (unplug the others, or pass --fido2-device).")

    def wrap(self, master_key: bytes, luggage_id, slot_id: str, slot_params: dict) -> bytes:
        self._refuse_to_race()
        self._luggage_id = luggage_id
        kek, candidate = self._candidate_keks(luggage_id, slot_params)[0]
        self._enrollment_uv = candidate.uv
        return LuggageAEAD(kek).encrypt_binary(
            master_key, aad=_keyslot_wrap_aad(luggage_id, slot_id))

    def unwrap(self, wrapped: bytes, luggage_id, slot_id: str, slot_params: dict):
        self._luggage_id = luggage_id
        candidates = self._candidate_keks(luggage_id, slot_params)
        for kek, candidate in candidates:
            try:
                master_key = LuggageAEAD(kek).decrypt_binary(
                    wrapped, aad=_keyslot_wrap_aad(luggage_id, slot_id))
            except BadPasswordOrCorruptedException:
                continue
            if len(master_key) != LuggageAEAD.key_length_bytes:
                continue
            self._last_unwrap_uv[slot_id] = candidate.uv
            self.last_error = None
            return master_key
        # The key answered (it holds a cryptoluggage credential and produced hmac-secret
        # output) but that output opened nothing. Either it is simply not enrolled in this
        # Luggage, or - on a CTAP 2.1 key, which keeps one CredRandom per UV state - its
        # PIN/UV state changed since enrollment, so the assertion derived from the "other"
        # CredRandom: the drift key add --fido2's enrollment-time warning describes. The label
        # (which records the enrollment-time state) is unreadable here, so this cannot tell
        # the two apart; say so, naming both, rather than a bare "did not open".
        uv_words = "performed" if candidates[0][1].uv else "not performed"
        self.last_error = (
            f"this key answered (user verification {uv_words}) but its output opened no "
            f"keyslot - it is not enrolled in this Luggage, or its PIN/UV state changed "
            f"since it was enrolled (then: open another way, `key remove` the old slot and "
            f"re-run `key add --fido2-nopin` / `--fido2-pin`)")
        return None

    def device_id(self):
        # Valid only after wrap()/unwrap() primed the cache for self._luggage_id -
        # _new_keyslot's kek()-before-device_id() call order (here: wrap()-before-
        # device_id()) guarantees this at enrollment time. Prefixed and paired with the
        # product name, like every other factor's device_id, so `key list`'s DEVICE column
        # reads consistently across types.
        if self._luggage_id is None:
            return None
        candidates = self._assertion_cache.get(self._luggage_id)
        if not candidates:
            return None
        return f"fido:{self.product_name or 'unknown'}:{_derive_device_id(candidates[0].output2)}"

    def label_extra(self) -> dict:
        info = self.info()
        return {
            "rp_id": FIDO2_RP_ID,
            "uv": "required" if self._enrollment_uv else "discouraged",
            "cred_model": "discoverable",
            "prf": "hmac-secret-v1",
            "aaguid": str(info.aaguid),
            "product": self.product_name,
            "uv_capability": _classify_uv_capability(info),
        }

    def verify_post_unlock(self, slot_id: str, label: dict) -> None:
        """Mandatory UV-consistency post-check (ROADMAP.md, revised 2026-09-16): the UV
        flag observed on the assertion that unlocked slot_id must match what enrollment
        recorded in label["uv"] - a mismatch means this assertion was derived from the
        "other" CredRandom (CTAP 2.1 keeps one per UV state), which happens if the key's
        alwaysUv policy (or firmware) drifted after enrollment. Silently trusting a
        mismatched candidate would mean deriving from state the enrollment-time check never
        saw - fail cleanly instead, naming `key add --fido2-nopin` / `--fido2-pin` as the fix."""
        observed_uv = self._last_unwrap_uv.get(slot_id)
        if observed_uv is None:
            return
        recorded = label.get("uv")
        observed = "required" if observed_uv else "discouraged"
        if recorded not in (None, observed):
            # Reachable on a key with a single CredRandom (CTAP 2.0 hmac-secret), where the
            # drifted assertion still unwraps; a CTAP 2.1 key's drifted assertion never
            # gets this far (different CredRandom, different KEK - see unwrap()).
            raise BadPasswordOrCorruptedException(
                f"This FIDO2 keyslot's user-verification state has changed since it was "
                f"enrolled (recorded {recorded!r}, observed {observed!r} just now) - "
                f"{uv_capability_message(label.get('uv_capability', 'unconfigured'))} "
                f"Open this Luggage another way (your passphrase), re-run `key add --fido2-nopin` / `--fido2-pin` to "
                f"re-enroll this key under its current state, then `key remove` the old slot.")

    def forget(self):
        """Drop every cached result, forcing the next wrap()/unwrap()/device_id() call to
        touch the device again. A caller that needs a guaranteed-fresh touch should
        normally just construct a new Fido2Factor instead (see this class's docstring) -
        kept for symmetry with the design sketch and for a caller that already holds one."""
        self._assertion_cache.clear()
        self._assertion_failures.clear()
        self._client_obj = None
        self._info_obj = None
        self._luggage_id = None
        self._enrollment_uv = None
        self._last_unwrap_uv.clear()

    # --- enrollment (key add --fido2) ---------------------------------------------------------

    def enroll_or_reuse_credential(self, luggage_id, require_uv_match: bool = False) -> dict:
        self._refuse_to_race()
        """The enrollment discovery rule (ROADMAP.md - mandatory): never call makeCredential
        without first proving no cryptoluggage credential exists on this device. Tries the
        ordinary KEK assertion first (which, on a device that already holds the credential,
        IS the enrollment - one touch, no separate discovery round trip); only on
        Fido2NoCredentialError does it create one, then re-asserts as verification (a second
        touch). :return: {"created": bool} - created=True means a fresh credential was
        minted just now (2 touches); False means an existing one was reused (1 touch).

        :param require_uv_match: refuse (KeyslotError) unless the assertion actually performed
          user verification exactly when this factor's `uv` asks for it - a "discouraged" factor
          escalated by the key (alwaysUv) or a "required" one that was not verified would
          otherwise record a uv state that is not the one the user chose."""
        start_pin_attempts(self.interaction)
        try:
            self._assert_cached(luggage_id)
            result = {"created": False}
        except Fido2NoCredentialError:
            self.creating = True
            self._phase("create")
            self._create_credential()
            self._assertion_failures.pop((luggage_id, self.uv), None)     # "no credential" no longer holds
            # The verification assertion: proves this exact unlock path reproduces a KEK,
            # rather than trusting the makeCredential response alone.
            self._phase("check")
            self._assert_cached(luggage_id)
            result = {"created": True}
        if require_uv_match:
            observed = self._assertion_cache[luggage_id][0].uv
            if observed != (self.uv == "required"):
                self.last_error = "user verification did not match the requested mode"
                raise KeyslotError(
                    "This key " + ("asked for a PIN although a touch-only slot was requested "
                                   "(it enforces user verification)." if observed else
                                   "did not verify a PIN although a PIN slot was requested.")
                    + " No keyslot was enrolled.")
            if observed and self.uv == "required":
                self._refuse_if_pin_is_not_a_factor(luggage_id)
        return result

    def _refuse_if_pin_is_not_a_factor(self, luggage_id) -> None:
        """A PIN slot is only worth its name if the key derives a DIFFERENT secret once the user is verified. Some keys
        (CTAP 2.0 era hmac-secret, one CredRandom for both states) return the same bytes for a bare touch: anyone holding
        the key and the file could then skip the PIN. Ask once more, touch only, and refuse when the secret is the same.
        One extra touch, at enrolment only."""
        pinned = self._assertion_cache[luggage_id]
        self._phase("compare")
        self.uv = "discouraged"
        del self._assertion_cache[luggage_id]
        try:
            bare = self._assert_cached(luggage_id)
        finally:
            self.uv = "required"
            self._assertion_cache[luggage_id] = pinned
        for mine in pinned:
            if any(not other.uv and hmac.compare_digest(mine.output1, other.output1) for other in bare):
                self.last_error = "the PIN does not change this key's secret"
                raise KeyslotError(
                    "This key returns the same secret with and without its PIN, so the PIN would not protect this "
                    "slot (anyone with the key and the file could open it with a touch). No keyslot was enrolled. "
                    "Use --fido2-nopin if a touch alone is what you want.")

    def _phase(self, name: str) -> None:
        """Tell an interaction that has a `phase` attribute (the CLI's) what the next touch is for."""
        if hasattr(self.interaction, "phase"):
            self.interaction.phase = name

    def _create_credential(self):
        if self.os_managed:
            from . import fido2_windows
            self.last_error = "a credential is not created through the Windows WebAuthn API"
            raise KeyslotError(fido2_windows.OS_CREATE_REFUSED)
        _require_fido2()
        from fido2.client import ClientError
        client = self._client()
        options = {
            "rp": {"id": FIDO2_RP_ID, "name": "cryptoluggage"},
            "user": {"id": FIDO2_USER_ID, "name": "cryptoluggage"},
            "challenge": secrets.token_bytes(32),
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {
                "residentKey": "required", "userVerification": self.uv},
            "timeout": DEFAULT_ENROLL_TIMEOUT_MS,
            "extensions": {"hmacCreateSecret": True},
        }
        try:
            with cancellable(DEFAULT_ENROLL_TIMEOUT_MS) as cancellation:
                client.make_credential(options, event=cancellation.event)
        except ClientError as ex:
            detail = _describe_client_error(ex, cancellation)
            self.last_error = f"{type(ex).__name__}: {detail}"
            self._note_pin_rejection(detail)
            raise KeyslotError(
                f"Could not create a FIDO2 credential on this device: {detail}") from ex
