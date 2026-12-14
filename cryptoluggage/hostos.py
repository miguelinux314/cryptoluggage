# -*- coding: utf-8 -*-
"""Where the operating systems differ, in one place.

Everything the package does that is not the same on Linux and on Windows asks this module, so that the rest of the code
has no `if windows` of its own and a Linux run never goes through a Windows branch. Each function says what it does on
each side; the Linux side is what the package always did.

Nothing here needs a Windows library to be imported: the Windows calls (ctypes, msvcrt) are imported inside the
function that uses them, so this module imports everywhere and the tests can run both sides by replacing `is_windows`.

Windows is implemented and has automated tests on Windows, but nobody has used it there by hand: see the manual's
"Operating systems" page.
"""
import codecs
import os
import shlex
import sys
import unicodedata


def is_windows() -> bool:
    """Whether this is Windows. Everything in the package asks this, never `os.name` or `sys.platform` itself."""
    return sys.platform == "win32"


TPM_UNSUPPORTED_ON_WINDOWS = ("TPM keyslots are not available on Windows: they need Linux (tpm2-tools, systemd and a Unix "
                              "socket). Open this luggage with its passphrase or a hardware key.")


# --- who owns what -------------------------------------------------------------------------------------------------

def owned_by_this_user(info: os.stat_result) -> bool:
    """Whether a stat result says the file or directory belongs to the user running this process.

    Linux: the owner id is compared with the process's. Windows: Python's stat does not report an owner (st_uid is
    always 0) and there is no cheap equivalent that does not need the security API, so this is True: what protects a
    Windows file from other accounts is its folder's inherited access list (a profile folder is private to its user),
    not an owner check that could be made here."""
    if not hasattr(os, "getuid"):
        return True
    return info.st_uid == os.getuid()


def is_superuser() -> bool:
    """Whether the process runs as root. Always False on Windows (an elevated process is not special-cased)."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


# --- where the account's files are ---------------------------------------------------------------------------------

def _windows_known_folder(folder_id: str) -> "str | None":
    """The path SHGetKnownFolderPath gives for the folder with the GUID `folder_id` (as text), or None. The value does
    not depend on environment variables: it is the profile's own location, the same for every process of the account."""
    import ctypes
    import uuid
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    value = uuid.UUID(folder_id)
    ident = GUID(value.time_low, value.time_mid, value.time_hi_version,
                 (ctypes.c_ubyte * 8)(*value.bytes[8:]))
    path = ctypes.c_wchar_p()
    windll = ctypes.windll
    shell32, ole32 = windll.shell32, windll.ole32
    shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_wchar_p)]
    result = shell32.SHGetKnownFolderPath(ctypes.byref(ident), 0, None, ctypes.byref(path))
    try:
        return path.value if result == 0 else None
    finally:
        ole32.CoTaskMemFree(path)


_FOLDERID_PROFILE = "5E6C858F-0E22-4760-9AFE-EA3317B67173"
_FOLDERID_LOCAL_APP_DATA = "F1B32785-6FBA-4FCF-9D55-7B8E7F157091"


def windows_profile() -> "str | None":
    """The account's profile folder (C:\\Users\\name), from the system and not from USERPROFILE; the environment's
    answer only when the system gives none."""
    try:
        found = _windows_known_folder(_FOLDERID_PROFILE)
    except Exception:
        found = None
    return found or os.path.expanduser("~")


def windows_local_app_data() -> "str | None":
    """The account's local application data folder (C:\\Users\\name\\AppData\\Local): not roaming, so a record kept
    there does not travel to the other machines of a domain account."""
    try:
        found = _windows_known_folder(_FOLDERID_LOCAL_APP_DATA)
    except Exception:
        found = None
    if found:
        return found
    profile = windows_profile()
    return os.path.join(profile, "AppData", "Local") if profile else None


# --- the terminal --------------------------------------------------------------------------------------------------

def terminal_window_size() -> "tuple | None":
    """(rows, columns, width_px, height_px) of the controlling terminal, or None if unknown. The pixel sizes are 0 where
    the system does not tell them (Windows)."""
    if is_windows():
        for fd in (1, 0, 2):
            try:
                size = os.get_terminal_size(fd)
            except (OSError, ValueError):
                continue
            if size.lines and size.columns:
                return size.lines, size.columns, 0, 0
        return None
    try:
        import fcntl, struct, termios
    except ImportError:
        return None
    for fd in (1, 0, 2):
        try:
            rows, cols, x_pixels, y_pixels = struct.unpack(
                "HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8))
        except OSError:
            continue
        if rows and cols:
            return rows, cols, x_pixels, y_pixels
    return None


def split_command_line(line: str) -> list:
    """shlex.split for what is typed at the program's own prompt. On Windows a backslash is an ordinary character (it
    separates folders there), so it escapes nothing: quote a name with spaces."""
    lexer = shlex.shlex(line, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    if is_windows():
        lexer.escape = ""
    return list(lexer)


# ---------------------------------------------------------------- box drawing on an output that cannot encode it
# Decided by the output's encoding alone: a UTF-8 terminal whose font lacks a glyph cannot be told apart.

_BORDER_SAMPLE = "\u2500\u2502\u250c\u2510\u2514\u2518\u251c\u2524\u252c\u2534\u253c\u256d\u256e\u256f\u2570"
_SQUARE_CORNERS = dict(zip("\u256d\u256e\u256f\u2570", "\u250c\u2510\u2518\u2514"))    # rounded -> square


def can_encode(text: str, encoding: str) -> bool:
    """Whether `encoding` holds every character of `text`. A stream with no encoding (a StringIO) holds anything."""
    if not encoding:
        return True
    try:
        text.encode(encoding)
    except (UnicodeError, LookupError):
        return False
    return True


def shows_borders(stream) -> bool:
    return can_encode(_BORDER_SAMPLE, getattr(stream, "encoding", None))


def _is_box_drawing(char: str) -> bool:
    return "\u2500" <= char <= "\u257f"


def _plain_border(char: str, encoding: str) -> str:
    """The nearest thing `encoding` has to a box-drawing character: one character, so that boxes stay aligned."""
    square = _SQUARE_CORNERS.get(char)
    if square and can_encode(square, encoding):      # old DOS code pages have the square corners only
        return square
    words = set(unicodedata.name(char, "").split())
    if "HORIZONTAL" in words and not words & {"VERTICAL", "UP", "DOWN"}:
        return "=" if "DOUBLE" in words else "-"
    if "VERTICAL" in words and not words & {"HORIZONTAL", "LEFT", "RIGHT"}:
        return "|"
    return "+"


def fit_borders(text: str, encoding: str) -> str:
    """`text` with the box-drawing characters that `encoding` lacks replaced; everything else is left as it is."""
    return "".join(_plain_border(char, encoding) if _is_box_drawing(char) and not can_encode(char, encoding) else char
                   for char in text)


def _border_errors(encoding: str, otherwise: str) -> str:
    """Register, and name, an encoding error handler: box drawing falls back to plain characters, and anything else that
    cannot be encoded goes to the `otherwise` handler, so that nothing but the borders changes."""
    name = f"cl-borders:{encoding}:{otherwise}"

    def handle(error):
        char = error.object[error.start]                   # one at a time: a run may mix borders and the rest
        if _is_box_drawing(char):
            return _plain_border(char, encoding), error.start + 1
        return codecs.lookup_error(otherwise)(
            UnicodeEncodeError(error.encoding, error.object, error.start, error.start + 1, error.reason))

    codecs.register_error(name, handle)
    return name


def prepare_console() -> None:
    """Make the standard streams cope with what the program prints (box drawing, the padlock marks) when their encoding
    cannot hold it (a Windows console or pipe in a legacy code page, a non-UTF-8 locale): borders are drawn with plain
    characters. On Windows anything else it cannot show is replaced too, since a UnicodeEncodeError in the middle of a box
    would end a command; elsewhere the stream treats it as it did before."""
    for stream in (sys.stdout, sys.stderr):
        try:
            otherwise = "replace" if is_windows() else (stream.errors or "strict")
            if not shows_borders(stream) and not otherwise.startswith("cl-borders:"):
                stream.reconfigure(errors=_border_errors(stream.encoding, otherwise))
            elif is_windows():
                stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass                           # not a text stream with that method (a replaced stream, no console at all)


def read_secret_bytes(prompt: str, write) -> "bytearray | None":
    """On a Windows console, one line typed without echo, as bytes: each key arrives as one character from the console and
    is encoded at once, so no str of the whole passphrase is ever made. `write` shows the prompt and the final newline.
    None where this cannot be done (not Windows, no console): the caller falls back to getpass.

    Backspace removes the last character, Ctrl+C raises KeyboardInterrupt, Enter ends the line; keys that send a prefix
    (arrows, function keys) are dropped."""
    if not is_windows():
        return None
    try:
        import msvcrt
        if not sys.stdin.isatty():
            return None
    except (ImportError, AttributeError, ValueError):
        return None
    buf = bytearray()
    lengths = []
    write(prompt)
    try:
        high = ""
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):
                break
            if ch == "\x03":
                raise KeyboardInterrupt
            if ch in ("\x00", "\xe0"):
                msvcrt.getwch()                  # the second half of a function or arrow key
                continue
            if ch == "\b":
                if lengths:
                    del buf[len(buf) - lengths.pop():]
                continue
            if "\ud800" <= ch <= "\udbff":       # the first half of a character outside the basic plane
                high = ch
                continue
            if high:
                ch, high = high + ch, ""
                ch = ch.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
            encoded = ch.encode("utf-8", "replace")
            buf += encoded
            lengths.append(len(encoded))
    finally:
        write("\n")
    return buf


# --- other processes -----------------------------------------------------------------------------------------------

def windows_session_id() -> "int | None":
    """The Windows session (the logged-in desktop) of this process: processes of the same session are this user's, as far
    as the fast-user-switching case goes. None when it cannot be told."""
    import ctypes
    session = ctypes.c_ulong()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session)):
        return None
    return session.value


def terminate_signals() -> tuple:
    """(polite, forced) signal numbers to end another process of this user: SIGTERM then SIGKILL on Linux. Windows has no
    signal that reaches another process, os.kill ends it at once with either, so both are SIGTERM there."""
    import signal
    polite = signal.SIGTERM
    return polite, getattr(signal, "SIGKILL", polite)
