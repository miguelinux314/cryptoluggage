#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`cl serve` (hidden): JSON lines over stdin/stdout; also the method layer behind `cl gui` (cryptoluggage/web.py).

JSON lines over stdin/stdout (see doc/gui-design.md, section 2): one request per line
`{"id": 7, "method": "secrets.list", "params": {...}}`, one reply per line
`{"id": 7, "ok": true, "result": ...}` or `{"id": 7, "ok": false, "error": {"code", "message"}}`, plus
unsolicited event lines `{"event": "touch", "text": "..."}`. One open Luggage per process. No network
port, no terminal reads: whatever needs the user (touch, PIN, passphrase) is an event, answered by
`luggage.provide`.

Threads: the main thread only reads stdin; a single worker thread runs the requests one by one (the
sqlite connection of the open Luggage lives in it); `luggage.provide` is answered by the reader
thread so it can unblock a request that is waiting for it.

Logging: this module logs method names and error codes to stderr, never params, never results.
"""
import base64
import contextlib
import csv
import hmac
import io
import json
import os
import queue
import re
import stat
import sys
import threading
import traceback

import cryptoluggage
from cryptoluggage import boot_media
from cryptoluggage import luggage as _luggage_module
from cryptoluggage.luggage import (
    Luggage, PassphraseFactor, KeyslotError, BadPathException, OverwriteRefuseError, SymlinkRefusedError, open_plaintext_for_write,
    BadPasswordOrCorruptedException, PossibleRollbackDetected, LuggageInUseError,
    InvalidLuggageParamsError, LuggageClosedError, LuggageIntegrityError)
from cryptoluggage.fido2_keyslot import Fido2Factor, Fido2Interaction, Fido2NotAvailableError
from cryptoluggage.passkey_keyslot import (
    PasskeyFactor, PASSKEY_RP_ID, PRF_OUTPUT_BYTES, SALT_BYTES, MIN_CREDENTIAL_ID_BYTES, MAX_CREDENTIAL_ID_BYTES,
    PASSKEY_ATTACHMENTS, b64decode as _passkey_b64decode, b64encode as _passkey_b64encode, public_passkeys_of)

PROTOCOL_VERSION = 1
# The CLI's PIN-retry gate (`cl open`): with this many PIN attempts or fewer left on a security key, no PIN is sent to it
# from here. The CLI can be told to go on anyway (`cl open --fido2`); this layer (and the page) cannot.
PIN_RETRIES_FLOOR = 2
PROMPT_TIMEOUT_SECONDS = 300
PREVIEW_MAX_BYTES = 256 * 1024
IMAGE_MAX_BYTES = 16 * 1024 * 1024
PDF_MAX_BYTES = 48 * 1024 * 1024
_IMAGE_MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
               ".webp": "image/webp", ".bmp": "image/bmp", ".svg": "image/svg+xml", ".ico": "image/x-icon"}
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

CREATE_KINDS = ("password", "fido2-nopin", "fido2-pin", "tpm-machine", "tpm-os", "none", "passkey")
ADD_KINDS = ("password", "fido2-nopin", "fido2-pin", "tpm-machine", "tpm-os", "tpm-session", "passkey")
# One bullet every passkey enrolment shows: how a passkey differs from a security key this program reads itself.
PASSKEY_COPY_NOTE = ("• EXTRA COPY OF THE SECRET: it passes through your browser and this local web server's memory (as raw "
                     "bytes, zeroed after use). Your operating system's network stack and the browser may also keep copies "
                     "that this program cannot erase.")
PASSKEY_PARAM_KEYS = ("credential_id", "prf", "salt", "prf_check", "uv", "uv_check", "attachment")
GENERATE_KINDS = {
    "safe64": (64, "safe"), "alpha32": (32, "alpha"), "full32": (32, "full"), "alpha16": (16, "alpha"),
}


def passphrase_strength(passphrase) -> dict:
    """The estimate the strength meters show (bits, time to crack, length) for a typed passphrase."""
    from cryptoluggage.__main__ import passphrase_bits, _format_crack_time, MIN_RECOMMENDED_PASSPHRASE_LENGTH
    bits = passphrase_bits(passphrase or "")
    return {"bits": round(bits, 1), "crack_time": _format_crack_time(bits) if passphrase else "",
            "length": len(passphrase or ""),
            "short": len(passphrase or "") < MIN_RECOMMENDED_PASSPHRASE_LENGTH,
            "min_recommended_length": MIN_RECOMMENDED_PASSPHRASE_LENGTH}


class ServeError(Exception):
    """An error with a stable machine-readable code."""

    def __init__(self, code: str, message: str, **data):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


def _symlink_error(ex, retryable: bool = True) -> "ServeError":
    """The reply for a plaintext write that met a symbolic link at its path: nothing was written. `resolved` is the real
    absolute path; the page offers to write there (a second call, which again refuses to follow a link)."""
    if not retryable:
        return ServeError("io_error", f"{ex.path!r} is a symbolic link to {ex.resolved!r}; nothing was written through it. "
                                       f"Remove the link or extract elsewhere.")
    return ServeError("symlink", f"{ex.path!r} is a symbolic link to {ex.resolved!r}; nothing was written.",
                      path=ex.path, resolved=ex.resolved)


class Cancelled(ServeError):
    def __init__(self):
        super().__init__("cancelled", "Cancelled.")


def _strip(text: str) -> str:
    return _ANSI.sub("", text).strip()


def _as_bytearray(value) -> bytearray:
    if value is None:
        raise ServeError("bad_params", "A passphrase is required.")
    if not isinstance(value, str):
        raise ServeError("bad_params", "The passphrase must be a string.")
    return bytearray(value.encode("utf-8"))


def _zero(buf) -> None:
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


class EventInteraction(Fido2Interaction):
    """The serve counterpart of the CLI's CliFido2Interaction: touch announcements and PIN requests are
    events, and the PIN is answered through `luggage.provide`. Same memoisation rule as the CLI one: a
    PIN is re-offered within one operation until the key rejects it (reject_pin)."""

    _PHASE_TEXT = {
        "create": "to create this key's cryptoluggage credential",
        "check": "again, to check the new credential",
        "enrol": "to add it to this Luggage",
        "verify": "to check that it opens this Luggage on its own",
    }

    def __init__(self, server: "Server"):
        self._server = server
        self._pin = None
        self.announce = False
        self.phase = None
        self.pin_withheld = None        # (retries left, message) when the retry gate forbids offering the key a PIN
        self.pin_was_needed = False     # ... and something then asked for one

    def withhold_pin(self, gate) -> None:
        self.pin_withheld = gate

    def prompt_up(self) -> None:
        why = self._PHASE_TEXT.get(self.phase) if self.announce else None
        self._server.emit({"event": "touch",
                           "text": "Touch your security key now" + (f" {why}" if why else "") + "..."})

    def acknowledge_touch(self) -> None:
        if self.announce:
            self._server.emit({"event": "touch_done", "text": "Touch received."})

    def request_pin(self, permissions, rp_id):
        if self.pin_withheld is not None:     # whatever was typed up front: nothing is offered to the key, nothing asked
            self.pin_was_needed = True
            return None
        if self._pin is not None:
            return self._pin
        self._pin = self._server.wait_for("pin", {"event": "pin_required",
                                                   "text": "Enter the security key's PIN."})
        return self._pin

    def request_uv(self, permissions, rp_id) -> bool:
        return True

    def reject_pin(self) -> None:
        self._pin = None


def _reject_pin_if_needed(interaction, ex) -> None:
    from cryptoluggage.__main__ import _reject_pin_if_needed as cli_version
    cli_version(interaction, ex)


def _confirmation(kind: str, text: str, word: "str | None") -> tuple:
    """(warning, word to confirm with) for enrolling `kind`: for a PCR-bound TPM kind with a bootable drive plugged in,
    `text` also says what that means and the word is boot_media.CONFIRM_WORD. Both from one look at the drives."""
    drive_warning = boot_media.enrolment_warning() if kind in ("tpm-machine", "tpm-os") else None
    return (f"{text}\n• {drive_warning}", boot_media.CONFIRM_WORD) if drive_warning else (text, word)


class Server:
    """The request loop. `fido2_device` / `fido2_device_source` are the test seam for a software
    authenticator (production leaves them None: ordinary device enumeration)."""

    def __init__(self, stdin, stdout, fido2_device=None, fido2_device_source=None, log=None):
        self._in = stdin
        self._out = stdout
        self._out_lock = threading.Lock()
        self._fido2_device = fido2_device
        self._fido2_device_source = fido2_device_source
        self._log = log if log is not None else sys.stderr
        self._requests = queue.Queue()
        self._answers = queue.Queue()
        self._waiting_for = None
        self.closing = False            # set when the owner of this server is shutting it down: no new prompt
        self.current_request = None     # the request the worker is running (the web layer labels its events with it)
        self._luggage = None
        self._main = None
        self._opened_with = None
        self._fido2_failure = None
        self.capture_stdout = True      # False for the web layer (several workers share one process)
        # None, or (the web layer) a context manager (path, writing=False) held around every file of this machine that
        # a method reads or writes; it raises for one that must not be touched (see luggage._guard_disk_files).
        self.disk_guard = None

    # ---- transport -------------------------------------------------------------------------------
    def emit(self, obj: dict) -> None:
        line = json.dumps(obj, ensure_ascii=False)
        with self._out_lock:
            self._out.write(line + "\n")
            self._out.flush()

    def _debug(self, text: str) -> None:
        try:
            self._log.write(f"serve: {text}\n")
            self._log.flush()
        except Exception:
            pass

    def wait_for(self, kind: str, event: dict):
        """Emit `event` and block until `luggage.provide` answers with `kind` (or cancels)."""
        while not self._answers.empty():          # stale answers from an earlier prompt
            self._answers.get_nowait()
        self._waiting_for = kind
        try:
            # Looked at only after the drain above: a closer sets this first and sends its "cancel" after, so one of the
            # two is always seen here.
            if self.closing:
                raise Cancelled()
            self.emit(event)
            answer_kind, value = self._answers.get(timeout=PROMPT_TIMEOUT_SECONDS)
        except queue.Empty:
            raise ServeError("timeout", "Nobody answered the prompt in time.")
        finally:
            self._waiting_for = None
        if answer_kind == "cancel":
            raise Cancelled()
        return value

    def serve_forever(self) -> None:
        worker = threading.Thread(target=self._worker, name="serve-worker")
        worker.start()
        try:
            for line in self._in:
                line = line.strip()
                if not line:
                    continue
                try:
                    request = json.loads(line)
                    if not isinstance(request, dict) or "method" not in request:
                        raise ValueError("not a request")
                except ValueError:
                    self.emit({"id": None, "ok": False,
                               "error": {"code": "bad_request", "message": "Not a JSON request line."}})
                    continue
                if request["method"] == "luggage.provide":
                    self._provide(request)
                else:
                    self._requests.put(request)
        finally:
            self._requests.put(None)       # stdin closed (or broke): the process exits
            worker.join()

    def _provide(self, request: dict) -> None:
        params = request.get("params") or {}
        kind = params.get("kind")
        if kind == "cancel":
            self._answers.put(("cancel", None))
            self._reply_ok(request, {"accepted": self._waiting_for is not None})
        elif self._waiting_for is None:
            self.emit({"id": request.get("id"), "ok": False,
                       "error": {"code": "nothing_pending", "message": "No prompt is waiting for an answer."}})
        elif kind != self._waiting_for:
            self.emit({"id": request.get("id"), "ok": False,
                       "error": {"code": "wrong_kind",
                                 "message": f"The pending prompt wants a {self._waiting_for!r}."}})
        else:
            value = params.get("value")
            if kind == "passphrase":
                value = _as_bytearray(value) if isinstance(value, str) else None
            self._answers.put((kind, value))
            self._reply_ok(request, {"accepted": True})

    def _reply_ok(self, request, result) -> None:
        self.emit({"id": request.get("id"), "ok": True, "result": result})

    def _worker(self) -> None:
        while True:
            request = self._requests.get()
            if request is None:
                break
            method = request.get("method")
            rid = request.get("id")
            captured = io.StringIO()
            self.current_request = request
            try:
                handler = self._handlers().get(method)
                if handler is None:
                    raise ServeError("unknown_method", f"Unknown method {method!r}.")
                params = request.get("params") or {}
                if not isinstance(params, dict):
                    raise ServeError("bad_params", "params must be an object.")
                with (contextlib.redirect_stdout(captured) if self.capture_stdout
                      else contextlib.nullcontext()), _luggage_module._guard_disk_files(self.disk_guard):
                    result = handler(**params)
                self._debug(f"{method} ok")
                self.emit({"id": rid, "ok": True, "result": result})
            except ServeError as ex:
                self._debug(f"{method} error {ex.code}")
                self.emit({"id": rid, "ok": False,
                           "error": {"code": ex.code, "message": ex.message, **ex.data}})
            except TypeError as ex:
                self._debug(f"{method} error bad_params")
                self.emit({"id": rid, "ok": False,
                           "error": {"code": "bad_params", "message": f"Bad parameters for {method}: {ex}"}})
            except Exception as ex:
                code, message = self._classify(ex)
                self._debug(f"{method} error {code}")
                if os.environ.get("CRYPTOLUGGAGE_DEBUG") == "1":
                    traceback.print_exc()
                self.emit({"id": rid, "ok": False, "error": {"code": code, "message": message}})
        self._close_luggage()

    @staticmethod
    def _classify(ex: Exception) -> tuple:
        if isinstance(ex, PossibleRollbackDetected):
            return "rollback_detected", str(ex)
        if isinstance(ex, LuggageInUseError):
            return "in_use", "This Luggage seems to be already open elsewhere. Close the other instance."
        if isinstance(ex, BadPasswordOrCorruptedException):
            return "unlock_failed", "Cannot open the Luggage: wrong passphrase or key, or the file is corrupted."
        if isinstance(ex, FileNotFoundError):
            return "not_found", str(ex)
        if isinstance(ex, FileExistsError):
            return "exists", str(ex)
        if isinstance(ex, OverwriteRefuseError):
            return "exists", f"{ex.path!r} already exists; it is not overwritten."
        if isinstance(ex, BadPathException):
            return "bad_path", str(ex)
        if isinstance(ex, KeyslotError):
            return "keyslot_error", str(ex)
        if isinstance(ex, Fido2NotAvailableError):
            return "fido2_unavailable", str(ex)
        if isinstance(ex, (InvalidLuggageParamsError, LuggageIntegrityError)):
            return "invalid_luggage", str(ex)
        if isinstance(ex, KeyError):
            return "not_found", f"Not found: {ex.args[0] if ex.args else ''}"
        if isinstance(ex, (OSError, ValueError)):
            return "io_error", f"{type(ex).__name__}: {ex}"
        return "internal", f"{type(ex).__name__}: {ex}"

    # ---- helpers ---------------------------------------------------------------------------------
    def _lug(self) -> Luggage:
        if self._luggage is None:
            raise ServeError("not_open", "No Luggage is open.")
        return self._luggage

    def _close_luggage(self) -> None:
        lug, self._luggage, self._main, self._opened_with = self._luggage, None, None, None
        if lug is not None:
            try:
                lug.close()
            except Exception:
                pass

    def _make_main(self):
        from cryptoluggage.__main__ import Main
        return Main(luggage=self._luggage)

    def _fido2_factor(self, interaction, device=None, **kwargs) -> Fido2Factor:
        return Fido2Factor(interaction=interaction, device=device if device is not None else self._fido2_device,
                           device_source=self._fido2_device_source, **kwargs)

    @staticmethod
    def _pin_gate(factor) -> "tuple | None":
        """(retries left, message) when no PIN may be offered to the key `factor` resolves to (no touch, no PIN needed to
        find out), else None. Also None when there is no single usable key: the operation reports that itself."""
        try:
            retries = factor.pin_retries()
        except (KeyslotError, Fido2NotAvailableError):
            return None
        if retries is None:
            return None
        count, power_cycle_state = retries
        if count <= PIN_RETRIES_FLOOR:
            return count, (f"This security key has only {count} PIN attempt(s) left before it locks, so no PIN is sent "
                           "to it from here. Use another way in. Only if you are sure of the PIN, `cl open --fido2` in "
                           "a terminal still sends it; a correct PIN restores the attempts.")
        if power_cycle_state:
            return count, ("This security key must be unplugged and plugged in again before another PIN attempt, so no "
                           "PIN is sent to it from here.")
        return None

    def _gated_key(self, interaction, **kwargs) -> tuple:
        """For an operation that may offer a PIN: (the retry gate or None, the device it was read from or the test seam's).
        When the gate is closed the interaction is told to give no PIN. The caller hands the very same device on, so the
        key that was checked is the key that is used."""
        probe = self._fido2_factor(interaction, **kwargs)
        gate = self._pin_gate(probe)
        if gate is not None:
            interaction.withhold_pin(gate)
        try:
            device = probe.device()
        except (KeyslotError, Fido2NotAvailableError):
            device = self._fido2_device
        return gate, device

    @staticmethod
    def _pin_retries_error(gate, message: str = None) -> ServeError:
        return ServeError("pin_retries_low", message or gate[1], pin_retries=gate[0])

    @staticmethod
    def _passkey_secret(value, what: str):
        """A PRF output from the request as a bytearray (the caller zeroes it). The web layer reads it straight from the
        socket into a bytearray (a framed binary request, see web.py), so it never exists as text in the request
        parameters; a client that can only send JSON text (`cl serve` on stdin/stdout) gives base64. Neither is a
        guarantee of no other copy: the kernel's socket buffers, the HTTP server's read buffer and the browser may hold
        copies this process cannot reach."""
        if isinstance(value, bytearray):
            if len(value) != PRF_OUTPUT_BYTES:
                _zero(value)
                raise KeyslotError(f"{what} must be {PRF_OUTPUT_BYTES} bytes.")
            return value
        return bytearray(_passkey_b64decode(value, what, PRF_OUTPUT_BYTES, PRF_OUTPUT_BYTES))

    @staticmethod
    def _passkey_unlock_factor(passkey) -> PasskeyFactor:
        """The factor for opening with a browser-computed PRF output: {"credential_id", "prf"} (`prf` raw bytes from a
        framed request, or base64 text). Nothing else is read. A malformed payload is `bad_params` (a page never sends
        one): it is not a wrong key, so it is not throttled."""
        if not isinstance(passkey, dict):
            raise ServeError("bad_params", "passkey must be an object.")
        raw = passkey.get("prf")
        prf = None
        try:
            credential_id = _passkey_b64decode(passkey.get("credential_id"), "credential_id",
                                               MIN_CREDENTIAL_ID_BYTES, MAX_CREDENTIAL_ID_BYTES)
            prf = Server._passkey_secret(raw, "prf")
            return PasskeyFactor(credential_id, prf)
        except KeyslotError as ex:
            raise ServeError("bad_params", str(ex))
        finally:
            _zero(prf)
            _zero(raw)

    @staticmethod
    def _passkey_enrol_factor(passkey) -> PasskeyFactor:
        """The factor for ENROLLING a passkey. The page sends the PRF output twice (`prf`, then `prf_check` from a second
        assertion over the same salt) and the user-verification flag seen each time: all must agree, or nothing is enrolled
        (a credential that does not reproduce its secret would lock the data away)."""
        if not isinstance(passkey, dict):
            raise ServeError("bad_params", "passkey must be an object.")
        raw_prf, raw_check = passkey.get("prf"), passkey.get("prf_check")
        prf = check = None
        try:
            try:
                credential_id = _passkey_b64decode(passkey.get("credential_id"), "credential_id",
                                                   MIN_CREDENTIAL_ID_BYTES, MAX_CREDENTIAL_ID_BYTES)
                salt = _passkey_b64decode(passkey.get("salt"), "salt", SALT_BYTES, SALT_BYTES)
                prf = Server._passkey_secret(raw_prf, "prf")
                check = Server._passkey_secret(raw_check, "prf_check")
            except KeyslotError as ex:
                raise ServeError("bad_params", str(ex))
            uv, uv_check = passkey.get("uv"), passkey.get("uv_check")
            if not isinstance(uv, bool) or not isinstance(uv_check, bool):
                raise ServeError("bad_params", "uv and uv_check must be true or false.")
            if not hmac.compare_digest(prf, check) or uv != uv_check:
                raise ServeError("passkey_unstable", "The passkey did not give the same secret twice (or changed its "
                                 "user verification between the two touches). It cannot be used as a keyslot. "
                                 "Nothing was enrolled.")
            if len(set(prf)) == 1:
                raise ServeError("passkey_unstable", "The passkey returned a constant secret. Nothing was enrolled.")
            attachment = passkey.get("attachment")
            try:
                return PasskeyFactor(credential_id, prf, salt=salt, uv=uv,
                                     attachment=attachment if attachment in PASSKEY_ATTACHMENTS else None)
            except KeyslotError as ex:
                raise ServeError("bad_params", str(ex))
        finally:
            for buf in (prf, check, raw_prf, raw_check):
                _zero(buf)

    @staticmethod
    def _expand(path) -> str:
        if not isinstance(path, str) or not path:
            raise ServeError("bad_params", "A path is required.")
        return os.path.expanduser(path)

    def _handlers(self) -> dict:
        return {
            "app.version": self.app_version,
            "luggage.info": self.luggage_info,
            "luggage.create": self.luggage_create,
            "luggage.open": self.luggage_open,
            "luggage.close": self.luggage_close,
            "luggage.compact": self.luggage_compact,
            "luggage.strength": self.luggage_strength,
            "luggage.create_warning": self.luggage_create_warning,
            "secrets.list": self.secrets_list,
            "secrets.get": self.secrets_get,
            "secrets.set": self.secrets_set,
            "secrets.rename": self.secrets_rename,
            "secrets.delete": self.secrets_delete,
            "secrets.generate": self.secrets_generate,
            "secrets.export_csv": self.secrets_export_csv,
            "secrets.import_csv": self.secrets_import_csv,
            "secrets.qr": self.secrets_qr,
            "files.tree": self.files_tree,
            "files.import": self.files_import,
            "files.import_many": self.files_import_many,
            "files.extract": self.files_extract,
            "files.mkdir": self.files_mkdir,
            "files.move": self.files_move,
            "files.delete": self.files_delete,
            "files.view": self.files_view,
            "files.image": self.files_image,
            "files.pdf": self.files_pdf,
            "keys.list": self.keys_list,
            "keys.warning": self.keys_warning,
            "keys.add": self.keys_add,
            "keys.remove": self.keys_remove,
            "keys.change_passphrase": self.keys_change_passphrase,
            "keys.identify": self.keys_identify,
            "sign.sign": self.sign_sign,
            "sign.verify": self.sign_verify,
            "sign.export_identity": self.sign_export_identity,
            "rollback.check": self.rollback_check,
        }

    # ---- app / luggage ---------------------------------------------------------------------------
    def app_version(self):
        return {"library": cryptoluggage.__version__, "protocol": PROTOCOL_VERSION,
                "python": sys.version.split()[0]}

    def luggage_info(self, path):
        """Public information only: nothing here needs (or asks for) a passphrase."""
        return self.public_info(self._expand(path))

    def public_info(self, path: str, fingerprint: bool = True) -> dict:
        """luggage_info's answer. Without `fingerprint` the file is read through sqlite only and there is no "sha256"
        (see Luggage.inspect): for the web layer, to look at a file that one of its workers has open. Not a method of
        the protocol."""
        from cryptoluggage.__main__ import _format_luggage_id_display, _format_version_label
        info = Luggage.inspect(path, fingerprint=fingerprint)
        out = {key: info[key] for key in (
            "name", "file_size_bytes", "sha256", "error", "params_error", "format_version", "kdf",
            "argon2_memory_cost_kib", "argon2_time_cost", "argon2_parallelism", "generation",
            "rollback_record_present", "rollback_quick_status", "reclaimable_bytes") if key in info}
        if info.get("luggage_id"):
            out["luggage_id_display"] = _format_luggage_id_display(info["luggage_id"])
        if "format_version" in info:
            out["format_label"] = _format_version_label(info["format_version"])
        counts = None
        if info.get("format_version", 0) >= 2:
            counts = Luggage.public_keyslot_counts(path)
        out["keyslot_counts_public"] = counts
        hints = sorted(h if h else "unknown" for h in Luggage.public_fido2_uv_hints(path))
        out["fido2_uv_hints"] = hints
        kinds = set(counts or {})
        out["has_passphrase"] = ("passphrase" in kinds) if counts is not None else True
        out["has_fido2"] = "fido2" in kinds
        out["has_tpm"] = "tpm2" in kinds
        out["has_passkey"] = "passkey" in kinds
        out["passkeys"] = Luggage.public_passkeys(path) if "passkey" in kinds else []
        out["passkey_rp_id"] = PASSKEY_RP_ID
        # The PIN field is shown only when every FIDO2 slot's hint says "required".
        out["pin_likely"] = bool(hints) and all(h == "required" for h in hints)
        return out

    def luggage_strength(self, passphrase):
        return passphrase_strength(passphrase)

    def _open_summary(self):
        lug = self._luggage
        return {"secrets": len(lug.secrets),
                "files": sum(1 for _ in lug.encrypted_fs.root.get_descendents(get_files=True, get_dirs=False)),
                "format_version": lug.params.format_version,
                "unlocked_with": getattr(lug, "_unlocked_slot_type", None),
                "name": os.path.basename(lug.path)}

    def luggage_open(self, path, passphrase=None, accept_rollback=None, only=None, pin=None, passkey=None,
                     allow_prompt=True):
        """Tries the keyslots in the CLI's order: TPM, then a FIDO2 key, then the passphrase. With a
        `passphrase` param only the passphrase is tried (one shot: a wrong one is error
        `wrong_passphrase`, for an inline retry). Without one and nothing hardware worked, a
        `passphrase_required` event asks for it (answer with luggage.provide), unless `allow_prompt` is
        False (the GUI's gate: the prompt takes one guess after another, which its throttle cannot count)."""
        if self._luggage is not None:
            raise ServeError("already_open", "A Luggage is already open in this process; close it first.")
        path = self._expand(path)
        if accept_rollback not in (None, "ACCEPT"):
            raise ServeError("bad_params", "accept_rollback must be the typed word ACCEPT.")
        accept = accept_rollback == "ACCEPT"
        no_tpm = os.environ.get("CRYPTOLUGGAGE_NO_TPM") == "1"
        no_fido2 = bool(os.environ.get("CRYPTOLUGGAGE_NO_FIDO2"))
        if not os.path.exists(path):
            raise FileNotFoundError(f"Luggage file {path!r} does not exist.")
        if passkey is not None:
            # The page computed the WebAuthn PRF output; this is the only try (the gate's throttle counts a failure).
            if passphrase is not None:
                raise ServeError("bad_params", "Give a passphrase or a passkey, not both.")
            factor = self._passkey_unlock_factor(passkey)
            try:
                try:
                    self._luggage = Luggage(path=path, passphrase=None, try_fido2=False, try_tpm=False,
                                            accept_rollback=accept, extra_factors=[factor])
                except BadPasswordOrCorruptedException:
                    raise ServeError("unlock_failed", "That passkey does not open this Luggage.")
            finally:
                factor.clear()
            self._opened_with = "passkey"
            return self._open_summary()
        if passphrase is not None:
            buf = _as_bytearray(passphrase)
            try:
                try:
                    self._luggage = Luggage(path=path, passphrase=buf, try_fido2=False, try_tpm=False,
                                            accept_rollback=accept)
                except BadPasswordOrCorruptedException:
                    raise ServeError("wrong_passphrase", "Wrong passphrase.")
            finally:
                _zero(buf)
            self._opened_with = "passphrase"
            return self._open_summary()

        if only is not None:
            # One way only (the web UI's per-method buttons): "tpm" or "fido2", nothing else is tried or asked.
            if only not in ("tpm", "fido2"):
                raise ServeError("bad_params", "only must be 'tpm' or 'fido2'.")
            if only == "tpm":
                if no_tpm or not Luggage.tpm_keyslots_present(path):
                    raise ServeError("unlock_failed", "There is no TPM keyslot to try.")
                try:
                    self._luggage = Luggage(path=path, passphrase=None, try_tpm=True, try_fido2=False,
                                            accept_rollback=accept)
                except BadPasswordOrCorruptedException as ex:
                    reason = getattr(ex, "tpm_failure_reason", None)
                    raise ServeError("unlock_failed", "The TPM did not open it" + (f" ({reason})." if reason else "."))
            else:
                if no_fido2 or not Luggage.fido2_keyslots_present(path):
                    raise ServeError("unlock_failed", "There is no security-key keyslot to try.")
                self._fido2_failure = None
                self._luggage = self._open_fido2(path, accept, pin=pin if isinstance(pin, str) and pin else None)
                if self._luggage is None:
                    kind, text = self._fido2_failure or ("other", "The security key did not open it.")
                    if kind == "pin_retries_low":
                        raise self._pin_retries_error(text)
                    if kind == "touch_timeout":
                        raise ServeError("touch_timeout", "No touch in time. Try again.")
                    if kind == "no_key":
                        raise ServeError("no_key", "No FIDO2 security key found. Plug it in and try again.")
                    raise ServeError("unlock_failed", "The security key did not open it.")
            self._opened_with = getattr(self._luggage, "_unlocked_slot_type", None)
            return self._open_summary()

        counts = Luggage.public_keyslot_counts(path)
        if not no_tpm and Luggage.tpm_keyslots_present(path):
            try:
                self._luggage = Luggage(path=path, passphrase=None, try_tpm=True, try_fido2=False,
                                        accept_rollback=accept)
            except BadPasswordOrCorruptedException as ex:
                reason = getattr(ex, "tpm_failure_reason", None)
                reason = f"TPM: {reason}" if reason else getattr(ex, "factor_detail", None)
                self.emit({"event": "info", "text": "The TPM did not open it"
                           + (f" ({reason})" if reason else "")
                           + "."})
        if self._luggage is None and not no_fido2 and Luggage.fido2_keyslots_present(path):
            self._luggage = self._open_fido2(path, accept)
        if self._luggage is None:
            if counts is not None and "passphrase" not in counts and "passkey" in counts:
                raise ServeError("passkey_required",
                                 "This Luggage opens with a passkey (and nothing else that worked here): use it in the page.",
                                 passkeys=Luggage.public_passkeys(path))
            if counts is not None and "passphrase" not in counts:
                kinds = " or ".join(sorted("a FIDO2 security key" if k == "fido2" else
                                           "this machine's TPM" if k == "tpm2" else k for k in counts))
                raise ServeError("hardware_only_failed",
                                 f"This Luggage has no passphrase: it opens only with {kinds}, and that did not "
                                 "work. Check that the key is plugged in (or the TPM reachable).")
            if not allow_prompt:
                raise ServeError("bad_params", "No passphrase was given, and nothing else opened this Luggage.")
            retry = False
            while self._luggage is None:
                event = {"event": "passphrase_required", "text": "Passphrase:", "retry": retry}
                if retry:
                    event["error"] = "Wrong passphrase."
                buf = self.wait_for("passphrase", event)
                try:
                    self._luggage = Luggage(path=path, passphrase=buf, try_fido2=False, try_tpm=False,
                                            accept_rollback=accept)
                except BadPasswordOrCorruptedException:
                    retry = True
                finally:
                    _zero(buf)
            self._opened_with = "passphrase"
        else:
            self._opened_with = getattr(self._luggage, "_unlocked_slot_type", None)
        return self._open_summary()

    def _open_fido2(self, path, accept, pin=None):
        interaction = EventInteraction(self)
        interaction._pin = pin             # a PIN typed on the page up front (otherwise it is asked for by an event)
        factor = self._fido2_factor(interaction, race=True)       # several keys connected: a touch on any opens
        try:
            factor.info()
        except (Fido2NotAvailableError, KeyslotError) as ex:
            self._fido2_failure = ("no_key", f"No usable security key: {ex}")
            self.emit({"event": "info", "text": f"No usable security key: {ex}"})
            return None
        gate = self._pin_gate(factor)
        if gate is not None:
            interaction.withhold_pin(gate)
            if (Luggage.public_fido2_uv_hints(path) == {"required"}
                    and all(item["uv"] for item in Luggage.public_passkeys(path))):
                # Every slot a key could open asks for the PIN: do not even ask for a touch.
                return self._fido2_gated(gate)
        try:
            return Luggage(path=path, passphrase=None, try_fido2=True, try_tpm=False,
                           fido2_interaction=interaction, accept_rollback=accept,
                           fido2_device=factor.device())
        except BadPasswordOrCorruptedException as ex:
            if interaction.pin_was_needed:
                return self._fido2_gated(gate)
            _reject_pin_if_needed(interaction, ex)
            detail = f"{getattr(ex, 'factor_detail', None) or ex}"
            # No touch in time, or a cancelled wait, tested no credential: it is not a wrong guess.
            kind = "touch_timeout" if ("no touch within" in detail or "cancelled" in detail) else "other"
            self._fido2_failure = (kind, f"The security key did not open it ({detail}).")
            self.emit({"event": "info", "text": f"The security key did not open it ({ex})."})
            return None

    def _fido2_gated(self, gate) -> None:
        """_open_fido2's outcome when only a PIN could have opened the Luggage and the retry gate holds it back."""
        self._fido2_failure = ("pin_retries_low", gate)
        self.emit({"event": "info", "text": gate[1]})
        return None

    def luggage_create(self, path, kind, passphrase=None, confirm=None, pin=None, passkey=None):
        if self._luggage is not None:
            raise ServeError("already_open", "A Luggage is already open in this process; close it first.")
        if kind not in CREATE_KINDS:
            raise ServeError("bad_params", f"kind must be one of {list(CREATE_KINDS)}.")
        path = self._expand(path)
        if os.path.lexists(path):
            raise FileExistsError(f"Luggage file {path} already exists. Refusing to overwrite it.")
        if kind == "password":
            buf = _as_bytearray(passphrase)
            try:
                if not buf:
                    raise ServeError("bad_params", "The passphrase is empty.")
                self._luggage = Luggage.create_new(path=path, passphrase=buf)
            finally:
                _zero(buf)
            self._opened_with = "passphrase"
            return self._open_summary()
        if kind == "none":
            # An EMPTY passphrase: the file opens for anyone who can read it (the page tries it by itself).
            if confirm != "OPEN":
                raise ServeError("confirmation_required", "Type OPEN to confirm.", word="OPEN",
                                 warning=self._hardware_create_warning("none"))
            empty = bytearray()
            self._luggage = Luggage.create_new(path=path, passphrase=empty)
            self._opened_with = "passphrase"
            return self._open_summary()
        if kind == "passkey":
            factor = self._passkey_enrol_factor(passkey)
            try:
                # The page enrols first. A passkey that verified the user (a PIN or fingerprint was asked) needs no
                # typed word; one that did not opens for anyone who can use it, so that one does. The flag comes from
                # the page and cannot be proved here (the assertion is made in the browser): like every typed word of
                # this API it guards the user against a mistake, not against a script that calls the API.
                if not factor.uv and confirm != self._PASSKEY_WORD:
                    raise ServeError("confirmation_required", f"Type {self._PASSKEY_WORD} to confirm.",
                                     word=self._PASSKEY_WORD, warning=self._hardware_create_warning(kind))
                self._luggage = self._create_passkey_only(path, factor)
            finally:
                factor.clear()
            self._opened_with = "passkey"
            return self._open_summary()
        # Hardware-only: the CLI's flow (cl create --fido2-nopin ...): throw-away passphrase, enrol, reopen
        # with only the new factor, then revoke the throw-away slot. The warning box + HARDWARE word are the
        # CLI's for the TPM; a FIDO2 key's touch is the confirmation.
        if kind.startswith("tpm"):
            warning, word = _confirmation(kind, self._hardware_create_warning(kind), "HARDWARE")
            if confirm != word:
                raise ServeError("confirmation_required", f"Type {word} to confirm.", word=word, warning=warning)
        self._luggage = self._create_hardware_only(path, kind, pin=pin if isinstance(pin, str) and pin else None)
        self._opened_with = self._luggage._unlocked_slot_type
        return self._open_summary()

    def luggage_create_warning(self, kind):
        """The CLI's box for creating a hardware-only Luggage, and the word to type (None: the touch confirms)."""
        if kind not in CREATE_KINDS or kind == "password":
            return {"warning": None, "word": None}
        if kind == "none":
            return {"warning": self._hardware_create_warning("none"), "word": "OPEN"}
        warning, word = _confirmation(
            kind, self._hardware_create_warning(kind),
            self._PASSKEY_WORD if kind == "passkey" else "HARDWARE" if kind.startswith("tpm") else None)
        return {"warning": warning, "word": word}

    _PASSKEY_WORD = "PASSKEY"

    @staticmethod
    def _hardware_create_warning(kind) -> str:
        if kind == "passkey":
            return ("NO passphrase: only this passkey will open this Luggage.\n"
                    "• This passkey did not ask for a PIN or fingerprint: anyone who can use it can open this Luggage.\n"
                    "• If the passkey is lost or deleted (a security key lost or reset; an account or device whose "
                    "synced passkeys are gone) the data is gone for good.\n"
                    "• It opens only in the browser page, on this machine (localhost); a passkey in your device or "
                    "account cannot be used from the command line.\n" + PASSKEY_COPY_NOTE)
        if kind == "none":
            return ("NO passphrase: this Luggage opens by itself, for anyone who can read the file.\n"
                    "• It protects nothing against another person using this account or copying the file.\n"
                    "• Use it only where the machine and the account are already trusted.")
        fido = kind.startswith("fido2")
        what = "this security key" if fido else "this machine's TPM"
        if fido:
            access = ("anyone who can touch the plugged-in key can open it (no PIN)" if kind == "fido2-nopin"
                      else "anyone with the plugged-in key and its PIN can open it")
            lapse = "a lost or reset key"
        else:
            access = "anyone who can run commands as you on this machine can open it, unattended"
            lapse = ("a TPM reset or a firmware change" if kind == "tpm-machine"
                     else "a TPM reset or a boot-chain (bootloader/Secure Boot) change")
        return (f"NO passphrase: only {what} will open this Luggage.\n"
                f"• {access[0].upper() + access[1:]}.\n"
                f"• {lapse[0].upper() + lapse[1:]} means the data is gone for good.")

    def _create_hardware_only(self, path, kind, pin=None):
        """Same steps as __main__._create_hardware_only_luggage, with events instead of the terminal and
        exceptions instead of sys.exit."""
        import secrets as _secrets
        from cryptoluggage.__main__ import _remove_failed_creation
        fido = kind.startswith("fido2")
        interaction = EventInteraction(self)
        interaction._pin = pin          # typed on the page up front; otherwise asked for by an event
        gate, device = None, self._fido2_device
        if fido:
            gate, device = self._gated_key(interaction)
            if gate is not None and kind == "fido2-pin":
                raise self._pin_retries_error(gate, f"Hardware-only Luggage NOT created. {gate[1]}")
        throwaway = bytearray(_secrets.token_urlsafe(32).encode("ascii"))
        lug = new_id = None
        witnessed = []      # the new file's id, known before the file exists (see _witness_new_luggage_ids)
        try:
            with _luggage_module._witness_new_luggage_ids(witnessed):
                lug = Luggage.create_new(path=path, passphrase=throwaway)
            new_id = lug.params.luggage_id
            passphrase_slot = lug.list_keyslots()[0]["slot_id"]
            main = self._luggage_main(lug)
            if fido:
                enrolled = main.trust_hw_key(confirm=False, interaction=interaction,
                                             pin=(kind == "fido2-pin"), fido2_device=device)
            else:
                enrolled = main.add_tpm(machine=(kind == "tpm-machine"), os=(kind == "tpm-os"),
                                        no_auth=False, confirm=False)
            if not enrolled:
                raise ServeError("create_failed", "The hardware keyslot was not enrolled.")
            wanted = "fido2" if fido else "tpm2"
            new_slots = [s for s in lug.list_keyslots() if s["slot_id"] != passphrase_slot]
            if len(new_slots) != 1 or new_slots[0].get("type") != wanted:
                raise ServeError("create_failed", "The enrolled keyslot is not the expected one.")
            new_slot_id = new_slots[0]["slot_id"]
            lug.close()
            lug = None
            self.emit({"event": "info", "text": "Verifying that it opens the Luggage on its own..."})
            if fido:
                interaction.phase = "verify"
                factor = self._fido2_factor(interaction, device=device)     # the key that was checked and enrolled
                lug = Luggage(path=path, passphrase=None, try_fido2=True, try_tpm=False,
                              fido2_interaction=interaction, fido2_device=factor.device())
                interaction.acknowledge_touch()
            else:
                lug = Luggage(path=path, passphrase=None, try_tpm=True, try_fido2=False)
            if lug.params.luggage_id != new_id:
                raise ServeError("create_failed", "Another file has taken the new one's place.")
            if getattr(lug, "_unlocked_slot_id", new_slot_id) != new_slot_id:
                raise ServeError("create_failed", "The Luggage was not opened by the new keyslot.")
            lug.revoke_keyslot(passphrase_slot)
            remaining = lug.list_keyslots()
            if len(remaining) != 1 or remaining[0].get("type") != wanted:
                raise ServeError("create_failed", "The final keyslot list is not exactly one hardware slot.")
            result, lug = lug, None
            return result
        except BaseException as ex:
            if lug is not None:
                try:
                    lug.close()
                except Exception:
                    pass
            outcome = _remove_failed_creation(path, new_id or (witnessed[-1] if witnessed else None))
            if interaction.pin_was_needed:      # a touch-only enrolment that turned out to need the PIN
                raise self._pin_retries_error(gate, f"Hardware-only Luggage NOT created. {outcome} {gate[1]}")
            if new_id is None and isinstance(ex, FileExistsError):
                raise                               # "exists": something is at that place, and stays
            if isinstance(ex, ServeError):
                raise ServeError(ex.code, f"Hardware-only Luggage NOT created ({ex.message}). {outcome}")
            raise ServeError("create_failed", f"Hardware-only Luggage NOT created "
                             f"({type(ex).__name__}: {ex}). {outcome}")
        finally:
            _zero(throwaway)

    def _create_passkey_only(self, path, factor: PasskeyFactor):
        """A Luggage opened only by this passkey: a throw-away passphrase slot, the passkey slot, a reopen with the passkey
        alone (proves the slot opens it with the secret just checked), then the throw-away slot is revoked. The new file is
        deleted on any failure."""
        import secrets as _secrets
        from cryptoluggage.__main__ import _remove_failed_creation
        throwaway = bytearray(_secrets.token_urlsafe(32).encode("ascii"))
        lug = new_id = None
        witnessed = []      # the new file's id, known before the file exists (see _witness_new_luggage_ids)
        try:
            with _luggage_module._witness_new_luggage_ids(witnessed):
                lug = Luggage.create_new(path=path, passphrase=throwaway)
            new_id = lug.params.luggage_id
            passphrase_slot = lug.list_keyslots()[0]["slot_id"]
            new_slot = lug.enroll_keyslot(factor)
            lug.close()
            lug = None
            lug = Luggage(path=path, passphrase=None, try_fido2=False, try_tpm=False, extra_factors=[factor])
            if lug.params.luggage_id != new_id:
                raise ServeError("create_failed", "Another file has taken the new one's place.")
            if getattr(lug, "_unlocked_slot_id", new_slot) != new_slot:
                raise ServeError("create_failed", "The Luggage was not opened by the new keyslot.")
            lug.revoke_keyslot(passphrase_slot)
            remaining = lug.list_keyslots()
            if len(remaining) != 1 or remaining[0].get("type") != "passkey":
                raise ServeError("create_failed", "The final keyslot list is not exactly one passkey slot.")
            result, lug = lug, None
            return result
        except BaseException as ex:
            if lug is not None:
                try:
                    lug.close()
                except Exception:
                    pass
            outcome = _remove_failed_creation(path, new_id or (witnessed[-1] if witnessed else None))
            if new_id is None and isinstance(ex, FileExistsError):
                raise                               # "exists": something is at that place, and stays
            if isinstance(ex, ServeError):
                raise ServeError(ex.code, f"Luggage NOT created ({ex.message}). {outcome}")
            raise ServeError("create_failed", f"Luggage NOT created ({type(ex).__name__}: {ex}). {outcome}")
        finally:
            _zero(throwaway)

    @staticmethod
    def _luggage_main(lug):
        from cryptoluggage.__main__ import Main
        return Main(luggage=lug)

    def luggage_close(self):
        self._close_luggage()
        return {"closed": True}

    # ---- secrets ---------------------------------------------------------------------------------
    def secrets_list(self):
        return [{"index": i, "name": name} for i, name in enumerate(self._lug().secrets)]

    def secrets_get(self, name):
        secrets = self._lug().secrets
        if name not in secrets:
            raise ServeError("not_found", f"Secret {name!r} not found.")
        return secrets[name]

    def secrets_set(self, name, text):
        if not isinstance(name, str) or not name.strip():
            raise ServeError("bad_params", "The secret name is empty.")
        if not isinstance(text, str):
            raise ServeError("bad_params", "text must be a string.")
        self._lug().secrets[name] = text
        return {"saved": True}

    def secrets_rename(self, name, new_name):
        secrets = self._lug().secrets
        new_name = str(new_name).strip()
        if name not in secrets:
            raise ServeError("not_found", f"Secret {name!r} not found.")
        if not new_name:
            raise ServeError("bad_params", "The new name is empty.")
        if new_name == name:
            raise ServeError("bad_params", "The new name is the same as the old one.")
        if new_name in secrets:
            raise ServeError("exists", f"A secret named {new_name!r} already exists; it is not overwritten.")
        # New name first, then drop the old one (a crash in between leaves both, never neither).
        secrets[new_name] = secrets[name]
        del secrets[name]
        return {"renamed": True}

    def secrets_delete(self, name):
        secrets = self._lug().secrets
        if name not in secrets:
            raise ServeError("not_found", f"Secret {name!r} not found.")
        del secrets[name]
        return {"deleted": True}

    def secrets_generate(self, kind="safe64"):
        from cryptoluggage.__main__ import _generate_password, _PASSWORD_CHOICES
        if kind not in GENERATE_KINDS:
            raise ServeError("bad_params", f"kind must be one of {list(GENERATE_KINDS)}.")
        length, alphabet = GENERATE_KINDS[kind]
        return _generate_password(length=length, alphabet_type=alphabet)

    def secrets_export_csv(self, disk_path, name=None, overwrite=False):
        """Write the secrets (or just `name`) as an UNENCRYPTED csv, two columns: name and text. The file is created with
        mode 0600; an existing one is refused with the code "exists" unless `overwrite`, a link at the path with "symlink"."""
        secrets = self._lug().secrets
        if name is not None and name not in secrets:
            raise ServeError("not_found", f"Secret {name!r} not found. Nothing was exported.")
        rows = [(n, secrets[n]) for n in sorted(secrets) if name is None or n == name]
        path = os.path.expanduser(disk_path)
        with _luggage_module._disk_file(path, writing=True):
            try:
                fd = open_plaintext_for_write(path, overwrite=bool(overwrite), mode=0o600, regular_only=True)
            except OverwriteRefuseError:
                raise ServeError("exists", f"{disk_path!r} already exists; it is not overwritten.")
            except SymlinkRefusedError as ex:
                raise _symlink_error(ex)
            except OSError as ex:
                raise ServeError("io_error", f"Cannot write {disk_path!r}: {ex.strerror or ex}.")
            with os.fdopen(fd, "w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                for row in rows:
                    writer.writerow(row)
        return {"written": os.path.abspath(path), "count": len(rows)}

    def secrets_import_csv(self, disk_path, replace=False, dry_run=False):
        """Read a csv of secrets (two columns per row: name and text) into the luggage, all or nothing. Names that already
        exist are overwritten only with `replace`; otherwise nothing is imported and the code is "exists". With `dry_run`
        nothing is imported: the reply says how many secrets the file holds, how many exist already, and what rows were
        skipped (fewer than two columns, or an empty name)."""
        secrets = self._lug().secrets
        try:
            text = self._read_bytes(disk_path).decode("utf-8")
        except UnicodeDecodeError:
            raise ServeError("bad_params", f"{disk_path!r} is not UTF-8 text.")
        except OSError as ex:
            raise ServeError("io_error", f"Cannot read {disk_path!r}: {ex.strerror or ex}.")
        found, skipped = {}, []
        try:
            for number, row in enumerate(csv.reader(io.StringIO(text, newline="")), start=1):
                if len(row) < 2 or not row[0].strip():
                    skipped.append(number)
                    continue
                found[row[0]] = row[1]
        except csv.Error as ex:
            raise ServeError("bad_params", f"{disk_path!r} is not a valid csv: {ex}")
        clashes = sorted(n for n in found if n in secrets)
        info = {"count": len(found), "overwrite": len(clashes), "overwrite_names": clashes[:20], "skipped": skipped[:50],
                "skipped_count": len(skipped)}
        if dry_run:
            return info
        if not found:
            raise ServeError("bad_params", "The file holds no secrets (two columns per row: name and text). Nothing was imported.")
        if clashes and not replace:
            raise ServeError("exists", f"{len(clashes)} of these secrets already exist; they are not overwritten. Nothing was imported.",
                             overwrite=len(clashes))
        secrets.set_many(found)                 # one write: all of it, or nothing
        return {**info, "imported": len(found)}

    def secrets_qr(self, name, prefix="pass:"):
        """The QR code of every line `<prefix> <value>` of a secret, like `cl secret qr`: for each, the value and the
        code as rows of "0" and "1" (the quiet zone included). Nothing is written anywhere."""
        import qrcode
        import qrcode.exceptions
        secrets = self._lug().secrets
        if name not in secrets:
            raise ServeError("not_found", f"Secret {name!r} not found.")
        if not isinstance(prefix, str) or not prefix.strip():
            raise ServeError("bad_params", "prefix must be a non-empty string.")
        expression = re.compile(r"\s*" + r"\s*".join(re.escape(part) for part in prefix.strip().split(" ")) + r"\s*(.+)\s*", re.IGNORECASE)
        codes = []
        for line in secrets[name].splitlines():
            match = expression.match(line)
            if not match:
                continue
            value = match.group(1).strip()
            code = qrcode.QRCode()
            code.add_data(value)
            try:
                code.make(fit=True)
            except qrcode.exceptions.DataOverflowError:
                raise ServeError("too_long", "A value is too long for a QR code.")
            codes.append({"value": value, "rows": ["".join("1" if cell else "0" for cell in row) for row in code.get_matrix()]})
        return {"codes": codes}

    # ---- files -----------------------------------------------------------------------------------
    def files_tree(self):
        lug = self._lug()
        cursor = lug.db_conn.cursor()
        sizes = None
        if lug.params.format_version == 2:
            sizes = lug._v2_stored_sizes(
                [node.token_id for node in lug.encrypted_fs.root.get_descendents(get_files=True, get_dirs=False)])

        def stored(file_node) -> int:
            if sizes is None:
                row = cursor.execute("SELECT LENGTH(token) FROM token_store WHERE id=?",
                                     (file_node.token_id,)).fetchone()
                return int(row[0]) if row and row[0] is not None else 0
            return sizes[file_node.token_id]

        rows = []

        def walk(node):
            for child in node.children.values():
                if hasattr(child, "children"):
                    rows.append({"path": child.path, "type": "dir", "size": 0})
                    walk(child)
                else:
                    rows.append({"path": child.path, "type": "file", "size": stored(child)})

        walk(lug.encrypted_fs.root)
        return rows

    def files_import(self, disk_path, virtual_path):
        disk_path = self._expand(disk_path)
        if not os.path.exists(disk_path):
            raise FileNotFoundError(f"{disk_path!r} does not exist.")
        self._lug().encrypted_fs[virtual_path] = disk_path
        return {"imported": True}

    def files_import_many(self, disk_paths, virtual_path):
        """Import several files and folders of this machine into the folder `virtual_path` of the luggage, all or nothing:
        everything that could be refused is checked first (a missing source, two sources with the same name, a name that
        already exists in the destination: nothing is ever overwritten), and if the import still fails half-way what it
        already added is deleted again. (A big import is committed in several transactions, so a crash in the middle of
        one can still leave part of it.)"""
        if not isinstance(disk_paths, list) or not disk_paths or not all(isinstance(p, str) and p for p in disk_paths):
            raise ServeError("bad_params", "disk_paths must be a non-empty list of paths.")
        fs = self._lug().encrypted_fs
        try:
            target = fs.dir_from_path(virtual_path, create=False)
        except KeyError:
            raise ServeError("not_found", f"The folder {virtual_path!r} does not exist in the luggage.")
        sources, names, clashes, missing = [], {}, [], []
        for raw in disk_paths:
            path = os.path.abspath(self._expand(raw))
            if not os.path.exists(path):
                missing.append(f"{path} does not exist.")
                continue
            name = os.path.basename(path)
            if name in names:
                clashes.append(f"{name!r} is in the list twice ({names[name]} and {path}).")
            elif name in target.children:
                clashes.append(f"{name!r} already exists in {virtual_path!r}.")
            names[name] = path
            sources.append(path)
        if clashes or missing:
            raise ServeError("exists" if clashes else "bad_path",
                             "\n".join(clashes + missing) + "\nNothing was imported.")
        before = {id(node) for node in fs.root.get_descendents(get_files=True, get_dirs=True)}
        try:
            with fs._import_batch():
                for path in sources:
                    fs[virtual_path] = path
        except BaseException:
            try:
                fs._undo_partial_import(before)
            except Exception as undo_error:          # the original error is the one to show
                print(f"Could not undo the partial import: {undo_error!r}", file=sys.stderr)
            raise
        return {"imported": len(sources)}

    def files_extract(self, virtual_path, disk_path, overwrite=False):
        disk_path = self._expand(disk_path)
        try:
            self._lug().encrypted_fs.export(virtual_path=virtual_path, output_path=disk_path,
                                            overwrite=bool(overwrite))
        except SymlinkRefusedError as ex:
            raise _symlink_error(ex, retryable=os.path.abspath(disk_path) == os.path.abspath(ex.path))
        return {"extracted": True}

    def files_mkdir(self, virtual_path):
        fs = self._lug().encrypted_fs
        if virtual_path in fs:
            raise ServeError("exists", f"{virtual_path!r} already exists.")
        fs._make_dir(virtual_path)
        return {"created": True}

    def files_move(self, source_path, target_path):
        self._lug().encrypted_fs.move(source_path=source_path, target_path=target_path)
        return {"moved": True}

    def files_delete(self, virtual_path, dry_run=False):
        fs = self._lug().encrypted_fs
        try:
            node = fs.get_node(virtual_path)
        except KeyError:
            raise BadPathException(f"Path {virtual_path} not found.")
        if not node.parent:
            raise BadPathException("Deleting the root folder is not supported")
        count = sum(1 for _ in node.get_descendents(get_files=True, get_dirs=True))
        if not dry_run:
            del fs[virtual_path]
        return {"count": count, "deleted": not dry_run}

    def files_view(self, virtual_path):
        fs = self._lug().encrypted_fs
        try:
            contents = fs[virtual_path]
        except KeyError:
            raise BadPathException(f"Path {virtual_path!r} not found.")
        if hasattr(contents, "children") or not isinstance(contents, (bytes, bytearray)):
            raise ServeError("is_folder", f"{virtual_path!r} is a folder, not a file.")
        data = bytes(contents)
        if len(data) > PREVIEW_MAX_BYTES:
            return {"binary": True, "size": len(data), "too_large": True}
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return {"binary": True, "size": len(data)}
        if "\x00" in text:
            return {"binary": True, "size": len(data)}
        return {"binary": False, "size": len(data), "text": text}

    def files_image(self, virtual_path):
        """An image file's bytes as base64 plus its MIME type, for a page to show in memory (a data: URL; nothing
        is written to disk). Only the common image extensions, up to IMAGE_MAX_BYTES."""
        mime = _IMAGE_MIME.get(os.path.splitext(virtual_path)[1].lower())
        if mime is None:
            raise ServeError("not_image", "This is not a known image type.")
        fs = self._lug().encrypted_fs
        try:
            contents = fs[virtual_path]
        except KeyError:
            raise BadPathException(f"Path {virtual_path!r} not found.")
        if hasattr(contents, "children") or not isinstance(contents, (bytes, bytearray)):
            raise ServeError("is_folder", f"{virtual_path!r} is a folder, not a file.")
        if len(contents) > IMAGE_MAX_BYTES:
            raise ServeError("too_large", f"The image is larger than {IMAGE_MAX_BYTES // (1024 * 1024)} MiB.")
        return {"mime": mime, "size": len(contents), "data": base64.b64encode(bytes(contents)).decode("ascii")}

    def files_pdf(self, virtual_path):
        """A PDF file's bytes as base64, for the page to show in the browser's own viewer from memory (a blob:
        URL; nothing is written to disk by cryptoluggage). Up to PDF_MAX_BYTES; the file must look like a PDF."""
        if not virtual_path.lower().endswith(".pdf"):
            raise ServeError("not_pdf", "This is not a PDF file.")
        fs = self._lug().encrypted_fs
        try:
            contents = fs[virtual_path]
        except KeyError:
            raise BadPathException(f"Path {virtual_path!r} not found.")
        if hasattr(contents, "children") or not isinstance(contents, (bytes, bytearray)):
            raise ServeError("is_folder", f"{virtual_path!r} is a folder, not a file.")
        if len(contents) > PDF_MAX_BYTES:
            raise ServeError("too_large", f"The PDF is larger than {PDF_MAX_BYTES // (1024 * 1024)} MiB.")
        if not bytes(contents[:1024]).lstrip().startswith(b"%PDF-") and b"%PDF-" not in bytes(contents[:1024]):
            raise ServeError("not_pdf", "The file does not start like a PDF.")
        return {"size": len(contents), "data": base64.b64encode(bytes(contents)).decode("ascii")}

    # ---- keys ------------------------------------------------------------------------------------
    def keys_list(self):
        from cryptoluggage.__main__ import (
            _format_slot_difficulty, _short_slot_id, _compact_device_id, _keyslot_counts,
            _format_keyslot_counts, _format_version_label)
        lug = self._lug()
        slots = lug.list_keyslots()
        rows, counts = [], {}
        for slot in slots:
            difficulty = _format_slot_difficulty(slot.get("params") or {})
            short_id = _short_slot_id(slot["slot_id"])
            if "private_info_error" in slot:
                rows.append({"slot_id": slot["slot_id"], "id": short_id, "type": "unknown", "device": "-",
                             "host": "-", "difficulty": difficulty, "created": "-",
                             "details": f"UNREADABLE PRIVATE INFO ({slot['private_info_error']})", "error": True})
                counts["unreadable"] = counts.get("unreadable", 0) + 1
                continue
            kind = slot.get("type")
            details = []
            if kind == "fido2":
                pin_slot = slot.get("uv") == "required"
                kind = "fido2-pin" if pin_slot else "fido2-nopin"
                details.append("touch + PIN" if pin_slot else "touch only")
            elif kind == "tpm2":
                details.append(f"bind {slot.get('pcr_binding')}, {slot.get('auth_scope')}")
            elif kind == "passkey":
                details.append("browser; " + ("touch + PIN/biometric" if slot.get("uv") == "required" else "touch only"))
                if slot.get("attachment"):
                    details.append("this device" if slot.get("attachment") == "platform" else "security key")
            counts[slot.get("type")] = counts.get(slot.get("type"), 0) + 1
            created = str(slot.get("creation_date") or slot.get("created") or "-")
            created = created[:16].replace("T", " ") if len(created) >= 16 else created
            host = slot.get("hostname") or next(iter(slot.get("hostnames") or []), None) or "-"
            rows.append({"slot_id": slot["slot_id"], "id": short_id, "type": kind,
                         "device": _compact_device_id(slot.get("device_id")) or "-", "host": host,
                         "difficulty": difficulty, "details": "; ".join(details) or "-",
                         "created": created, "opened_this_session": slot["slot_id"] == getattr(lug, "_unlocked_slot_id", None)})
        public = self.luggage_info(lug.path)
        public.pop("error", None)
        from cryptoluggage.__main__ import (_system_info_rows, _BOX_OK_STYLE, _BOX_WARN_STYLE, _BOX_ERROR_STYLE,
                                            _BOX_DEV_STYLE, _BOX_INFO_STYLE)
        # Like `cl info`: the version rows compare with PyPI (one lookup a day, 2 s timeout) unless
        # CRYPTOLUGGAGE_NO_UPDATE_CHECK is set. The CLI's colour coding as a word the GUI colours: [label, value, level or None]
        levels = {_BOX_OK_STYLE: "ok", _BOX_WARN_STYLE: "warn", _BOX_ERROR_STYLE: "error",
                  _BOX_DEV_STYLE: "dev", _BOX_INFO_STYLE: "info"}
        return {"slots": rows, "summary": _format_keyslot_counts(counts) if counts else "no keyslots",
                "info": public, "rollback": self.rollback_check(),
                "system": [[row[0], row[1], levels.get(row[2]) if len(row) > 2 else None]
                           for row in _system_info_rows(check_updates=not os.environ.get("CRYPTOLUGGAGE_NO_UPDATE_CHECK"))]}

    _KEY_WARNINGS = {
        "fido2-nopin": ("Opening will need only this key and a touch (no PIN).\n"
                        "• Anyone who can touch it while it is plugged in can open this Luggage.\n"
                        "• A lost or reset key disables its slot in every Luggage it was enrolled in, "
                        "so keep another way in.", "TRUST"),
        "fido2-pin": ("Opening will need this key, a touch and its PIN.\n"
                      "• A lost or reset key disables its slot in every Luggage it was enrolled in, "
                      "so keep another way in.", "TRUST"),
        "passkey": ("This passkey did not ask for a PIN or fingerprint: opening will need only the passkey itself in "
                    "the browser page.\n"
                    "• Anyone who can use the passkey (touch it, or unlock the device that holds it) can open this "
                    "Luggage.\n"
                    "• It opens only in the page on localhost, never from the command line unless it is on a "
                    "roaming security key.\n"
                    "• A security key that is lost or reset, or a synced passkey whose account or device is gone, "
                    "disables its slot, so keep another way in.\n" + PASSKEY_COPY_NOTE, "TRUST"),
        "tpm-machine": ("This enrols this machine's TPM as a way to open the Luggage.\n"
                        "• The master key is sealed in the TPM, together with a local secret kept outside the "
                        "Luggage (never copied with it).\n"
                        "• Anyone who can run commands as you on this machine opens the Luggage without typing "
                        "anything: your screen lock is the only barrier.\n"
                        "• It stops working after a firmware/UEFI update, or after you change a firmware setting "
                        "(boot order, Secure Boot). Kernel, bootloader and OS updates don't affect it.\n"
                        "• Losing the local secret, or moving the Luggage to another machine, disables only this "
                        "keyslot; your other keyslots keep working.", "MACHINE"),
        "tpm-os": ("This enrols this machine's TPM as a way to open the Luggage.\n"
                   "• The master key is sealed in the TPM, together with a local secret kept outside the "
                   "Luggage (never copied with it).\n"
                   "• Anyone who can run commands as you on this machine opens the Luggage without typing "
                   "anything: your screen lock is the only barrier.\n"
                   "• It stops working after a bootloader or Secure Boot certificate update. A plain kernel "
                   "update is fine with GRUB.\n"
                   "• Losing the local secret, or moving the Luggage to another machine, disables only this "
                   "keyslot; your other keyslots keep working.", "OS"),
        "tpm-session": ("This enrols this machine's TPM as a way to open the Luggage.\n"
                        "• The master key is sealed in the TPM, together with a local secret kept outside the "
                        "Luggage (never copied with it).\n"
                        "• Anyone who can run commands as you on this machine opens the Luggage without typing "
                        "anything: your screen lock is the only barrier.\n"
                        "• It stops working at the next reboot, by design.\n"
                        "• Losing the local secret, or moving the Luggage to another machine, disables only this "
                        "keyslot; your other keyslots keep working.", "REBOOT"),
    }

    def keys_warning(self, kind):
        """The CLI's warning text and typed word for enrolling `kind` (None for a password)."""
        if kind == "password":
            return {"warning": None, "word": None}
        if kind not in self._KEY_WARNINGS:
            raise ServeError("bad_params", f"kind must be one of {list(ADD_KINDS)}.")
        warning, word = _confirmation(kind, *self._KEY_WARNINGS[kind])
        return {"warning": warning, "word": word}

    def keys_add(self, kind, passphrase=None, confirm=None, allow_empty=False, passkey=None):
        """Enrols a key. Hardware kinds need `confirm` to be the CLI's typed word (see keys.warning);
        touch / PIN prompts are events."""
        lug = self._lug()
        if kind not in ADD_KINDS:
            raise ServeError("bad_params", f"kind must be one of {list(ADD_KINDS)}.")
        if kind == "password":
            buf = _as_bytearray(passphrase)
            try:
                if not buf and not allow_empty:
                    raise ServeError("bad_params", "The passphrase is empty.")
                slot_id = lug.enroll_keyslot(PassphraseFactor(buf))
            finally:
                _zero(buf)
            return {"slot_id": slot_id, "output": "", "enrolled": True}
        text, word = _confirmation(kind, *self._KEY_WARNINGS[kind])
        if kind != "passkey" and confirm != word:
            raise ServeError("confirmation_required", f"Type {word} to confirm.", word=word, warning=text)
        if kind == "passkey":
            factor = self._passkey_enrol_factor(passkey)
            try:
                # Typed word only when the passkey did not verify the user (see luggage_create); the flag is the page's.
                if not factor.uv and confirm != word:
                    raise ServeError("confirmation_required", f"Type {word} to confirm.", word=word, warning=text)
                if any(item["credential_id"] == _passkey_b64encode(factor.credential_id)
                       for item in public_passkeys_of(lug._v2_read_keyslots())):
                    raise ServeError("keyslot_error", "That passkey is already a keyslot of this Luggage.")
                slot_id = lug.enroll_keyslot(factor)
            finally:
                factor.clear()
            return {"slot_id": slot_id, "enrolled": True}
        main = self._make_main()
        before = {s["slot_id"] for s in lug.list_keyslots()}
        interaction = None
        if kind.startswith("fido2"):
            interaction = EventInteraction(self)
            gate, device = self._gated_key(interaction)
            if gate is not None and kind == "fido2-pin":
                raise self._pin_retries_error(gate)
            ok = main.trust_hw_key(confirm=False, interaction=interaction, pin=(kind == "fido2-pin"),
                                   fido2_device=device)
        else:
            ok = main.add_tpm(machine=(kind == "tpm-machine"), os=(kind == "tpm-os"),
                              session=(kind == "tpm-session"), confirm=False)
        added = [s["slot_id"] for s in lug.list_keyslots() if s["slot_id"] not in before]
        if (not ok or not added) and interaction is not None and interaction.pin_was_needed:
            raise self._pin_retries_error(interaction.pin_withheld)
        if not ok or not added:
            raise ServeError("keyslot_error", "No keyslot was enrolled.")
        return {"slot_id": added[0], "enrolled": True}

    def keys_remove(self, slot_id, confirm=None):
        """The library's own checks apply (never the last slot). Leaving the Luggage without a passphrase
        needs the CLI's typed word in `confirm` (error `confirmation_required` carries word and warning)."""
        lug = self._lug()
        slots = lug.list_keyslots()
        matches = [s for s in slots if s["slot_id"] == slot_id]
        if not matches:
            raise ServeError("not_found", "No such keyslot.")
        if len(slots) == 1:
            raise ServeError("keyslot_error", "The last remaining keyslot cannot be removed.")
        remaining = [s for s in slots if s["slot_id"] != slot_id]
        if remaining and not any(s.get("type") == "passphrase" for s in remaining):
            session_scoped = [s for s in remaining if (s.get("auth_scope") or s.get("scope")) == "session"]
            if len(session_scoped) == len(remaining):
                raise ServeError("keyslot_error",
                                 "Refusing: this would leave only a session-scoped slot, which stops working at "
                                 "the next reboot. Enrol a persistent keyslot first.")
            fido_left = [s for s in remaining if s.get("type") == "fido2"]
            devices = {s.get("device_id") for s in fido_left}
            if len(fido_left) == len(remaining) and len(devices) == 1:
                word = "LOSE"
                warning = (f"After this, the only way to open this Luggage will be "
                           f"{fido_left[0].get('product') or 'this key'!r} (device {next(iter(devices))}).\n"
                           "• No passphrase, no backup key.\n"
                           "• Losing, resetting, or breaking it (including automatically, after 8 wrong PIN "
                           "attempts from ANY application) loses this Luggage permanently.")
            else:
                word = "NOPASS"
                names = ", ".join(f"{s.get('type')} (device {s.get('device_id')})" if s.get("device_id")
                                  else str(s.get("type")) for s in remaining)
                warning = f"After this, this Luggage will have no passphrase - only: {names}."
            if confirm != word:
                raise ServeError("confirmation_required", f"Type {word} to confirm.", word=word, warning=warning)
        lug.revoke_keyslot(slot_id)
        return {"revoked": True}

    def luggage_compact(self, force=True):
        """Reclaim unused space in the file (the CLI's `compact`): {"compacted", "size_before", "size_after",
        "reclaimable_before"}."""
        return self._lug().compact(force=bool(force))

    def keys_change_passphrase(self, slot_id=None, new=None, allow_empty=False):
        """Changes the passphrase keyslot (the CLI's `key pass`). An open luggage allows key changes without
        re-authentication: the current passphrase is not asked for. The library picks the slot (the one that unlocked
        this session if it is a passphrase slot, else the only one); a `slot_id` given must name that one, or nothing is
        changed. No backup copy is written (the change is one database transaction), and the KDF is reset to the current
        default."""
        lug = self._lug()
        new_buf = _as_bytearray(new)
        try:
            if not new_buf and not allow_empty:
                raise ServeError("bad_params", "The new passphrase is empty.")
            if slot_id:
                passphrase_slots = [s["slot_id"] for s in lug.list_keyslots() if s.get("type") == "passphrase"]
                changed = (lug._unlocked_slot_id if lug._unlocked_slot_id in passphrase_slots
                           else passphrase_slots[0] if len(passphrase_slots) == 1 else None)
                if changed is None or not changed.startswith(str(slot_id)):
                    raise ServeError("keyslot_error", "That is not the keyslot a passphrase change would change: it "
                                     "is the one that opened this Luggage, or else the only passphrase keyslot.")
            lug.change_passphrase(new_buf)
            lug.compact(force=True)
        finally:
            _zero(new_buf)
        return {"changed": True}

    def keys_identify(self):
        """Touch a connected FIDO2 key and say which keyslot it opens."""
        from cryptoluggage.__main__ import _short_slot_id
        lug = self._lug()
        interaction = EventInteraction(self)
        _, device = self._gated_key(interaction)
        found = factor = None
        for uv in ("discouraged", "required"):
            factor = self._fido2_factor(interaction, device=device, uv=uv, after=factor)    # one look-up, one wrong PIN
            found = lug.find_keyslot_for_factor(factor)
            if found is not None:
                break
        if found is None and interaction.pin_was_needed:
            raise self._pin_retries_error(interaction.pin_withheld)
        return {"slot_id": found, "id": _short_slot_id(found) if found else None}

    # ---- signing ---------------------------------------------------------------------------------
    @staticmethod
    def _read_bytes(path) -> bytes:
        """A regular file's content. Links are followed. Anything else is refused: reading a FIFO would hold the request
        until somebody wrote to it, so it is opened without blocking and looked at before reading."""
        with _luggage_module._disk_file(os.path.expanduser(path)):
            fd = os.open(os.path.expanduser(path), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ServeError("io_error", f"Cannot read {path!r}: it is not a regular file.")
                with os.fdopen(fd, "rb", closefd=False) as f:
                    return f.read()
            finally:
                os.close(fd)

    def sign_sign(self, virtual_path=None, disk_path=None, signature_path=None, overwrite=False):
        """Sign a file. With `signature_path` the record is also written there (JSON, like `cl sign`); an existing file is
        refused with the code "exists" unless `overwrite`."""
        lug = self._lug()
        if (virtual_path is None) == (disk_path is None):
            raise ServeError("bad_params", "Give exactly one of virtual_path or disk_path.")
        if virtual_path is not None:
            message = lug.encrypted_fs[virtual_path]
            if hasattr(message, "children"):
                raise ServeError("is_folder", "Only a file can be signed.")
            message = bytes(message)
        else:
            message = self._read_bytes(disk_path)
        record = lug.sign_identity(message)
        if signature_path is not None:
            path = os.path.expanduser(signature_path)
            with _luggage_module._disk_file(path, writing=True):
                try:
                    fd = open_plaintext_for_write(path, overwrite=bool(overwrite), mode=0o644, regular_only=True)
                except OverwriteRefuseError:
                    raise ServeError("exists", f"{signature_path!r} already exists; it is not overwritten.")
                except SymlinkRefusedError as ex:
                    raise _symlink_error(ex)
                except OSError as ex:
                    raise ServeError("io_error", f"Cannot write {signature_path!r}: {ex.strerror or ex}.")
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(record, handle, indent=2)
                    handle.write("\n")
        return record

    def sign_verify(self, disk_path, record=None, public_key=None, signature_path=None):
        """`record` is the JSON object (or its text), or `signature_path` a file holding it. Without `public_key` the open
        Luggage's identity is used."""
        if signature_path is not None:
            try:
                record = self._read_bytes(signature_path).decode("utf-8")
            except (OSError, UnicodeDecodeError) as ex:
                raise ServeError("io_error", f"Cannot read {signature_path!r}: {getattr(ex, 'strerror', None) or ex}.")
        if isinstance(record, str):
            try:
                record = json.loads(record)
            except ValueError as ex:
                raise ServeError("bad_params", f"The record is not JSON: {ex}")
        if not isinstance(record, dict):
            raise ServeError("bad_params", "The record must be a JSON object.")
        message = self._read_bytes(disk_path)
        key = public_key.strip() if isinstance(public_key, str) and public_key.strip() else None
        if key is None:
            key = self._lug().params.luggage_id
        if not key or len(key) != 5184:
            raise ServeError("no_identity", "No ML-DSA-87 identity to verify against (not format_version 2).")
        valid = bool(cryptoluggage.verify_identity_signature(key, message, record))
        return {"valid": valid, "reason": "Valid signature." if valid else "INVALID signature."}

    def sign_export_identity(self, disk_path):
        lug = self._lug()
        if not lug.params.luggage_id_is_identity_key:
            raise ServeError("no_identity", "This Luggage has no ML-DSA-87 identity to export (not format_version 2).")
        target = os.path.expanduser(disk_path)
        with _luggage_module._disk_file(target, writing=True):
            try:
                fd = open_plaintext_for_write(target, overwrite=False, mode=0o644)
            except SymlinkRefusedError as ex:
                raise _symlink_error(ex)
            except OverwriteRefuseError:
                raise ServeError("exists", f"{disk_path!r} already exists; it is not overwritten.")
            with os.fdopen(fd, "w") as f:
                f.write(lug.params.luggage_id)
        return {"written": target}

    def rollback_check(self):
        lug = self._lug()
        verdict = lug.check_rollback_detector()
        if lug.params.format_version < 2:
            status = "unknown"
            explanation = "This Luggage has no identity to check against (not format_version 2)."
        elif verdict["rollback_detected"]:
            status = "invalid"
            explanation = ("This file's generation is BEHIND the one previously seen on this machine: it may "
                           "have been replaced with an older copy.")
        elif verdict["recorded_generation"] is None:
            status = "unknown"
            explanation = "This machine has no verifiable record of this Luggage to compare with."
        else:
            status = "ok"
            explanation = "The file's generation is not behind this machine's record."
        return {"status": status, "explanation": explanation,
                "current_generation": verdict["current_generation"],
                "recorded_generation": verdict["recorded_generation"]}


def main(argv=None) -> int:
    """Entry point of `cl serve`: protocol on the original stdout, everything else to stderr."""
    protocol_out = os.fdopen(os.dup(1), "w", encoding="utf-8", buffering=1)
    os.dup2(2, 1)                       # nothing printed by library code can corrupt the protocol
    sys.stdout = sys.stderr
    stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8")
    server = Server(stdin=stdin, stdout=protocol_out)
    server.emit({"event": "ready", "protocol": PROTOCOL_VERSION})
    server.serve_forever()
    return 0
