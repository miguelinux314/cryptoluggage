"""Keeps the tests away from this machine's real security hardware: the TPM access broker's socket, the FIDO2 device
nodes (/dev/hidraw*) and the TPM device nodes (/dev/tpm*). Installed by isolated_env (this process) and by
child_isolation/sitecustomize.py (the Python processes the tests start). Standard library only: it must not import
cryptoluggage or fido2.

Two layers:
  1. Front door: the ways the code under test looks for the hardware find nothing, so nothing is even attempted.
     Connecting to the broker socket fails as if it did not exist, globbing the device nodes finds none, and os.access()
     says no to them.
  2. Backstop: an audit hook refuses (RealHardwareBlocked) whatever gets past that: opening a device node, connecting to
     the broker socket, or running the system's tpm2 tools (which open the TPM themselves).
The fake devices (test/fake_tpm2, fake_fido2, fake_webauthn, brokers on temporary sockets) are not affected.

Not covered: a child that is not Python, or that is started with -I / -S or without PYTHONPATH.

Only the opt-in hardware tests lift it, for as long as their own tests run: see real_hardware()."""
import contextlib
import errno
import glob
import os
import shutil
import socket
import sys

BROKER_SOCKET = "/run/cryptoluggage-tpmd.sock"       # cryptoluggage.tpmd.protocol.SOCKET_PATH (a test compares them)
DEVICE_PREFIXES = ("/dev/hidraw", "/dev/tpm")        # /dev/tpm* includes /dev/tpmrm*
_SYSTEM_PROGRAM_DIRS = ("/usr/", "/bin/", "/sbin/")

# Test seam: paths the backstop treats like a device node, so that it can be checked without naming a real one.
extra_forbidden = set()

_allowed = 0
_installed = False


class RealHardwareBlocked(PermissionError):
    """The backstop refused to let a test reach real hardware."""


def blocking() -> bool:
    return _allowed == 0


def opted_in() -> bool:
    """Whether this run asked for the tests that use real hardware."""
    return (os.environ.get("CRYPTOLUGGAGE_HW_TESTS") == "1"
            or (hasattr(os, "geteuid") and os.geteuid() == 0 and os.environ.get("CRYPTOLUGGAGE_SUDO_TESTS") == "1"))


@contextlib.contextmanager
def real_hardware():
    """Lifts the isolation in this process, for the opt-in hardware tests only. Does nothing unless the run opted in (see
    opted_in), so a test that uses it by mistake stays isolated in a regular run."""
    global _allowed
    lift = 1 if opted_in() else 0
    _allowed += lift
    try:
        yield bool(lift)
    finally:
        _allowed -= lift


def _text(value) -> "str | None":
    try:
        value = os.fspath(value)
    except TypeError:                   # a file descriptor, or no path at all
        return None
    value = os.fsdecode(value)
    return None if "\0" in value else value          # a NUL: an abstract socket, or not a usable path


def _absolute(path: str) -> str:
    if os.path.isabs(path):
        return os.path.normpath(path)
    try:
        return os.path.normpath(os.path.join(os.getcwd(), path))
    except OSError:                                   # the current directory was removed
        return path


def is_device(value) -> bool:
    path = _text(value)
    if path is None:
        return False
    path = _absolute(path)
    if path.startswith(DEVICE_PREFIXES) or path in extra_forbidden:
        return True
    # A link under /dev (udev rules make such aliases) counts as what it points to.
    return path.startswith("/dev/") and os.path.realpath(path).startswith(DEVICE_PREFIXES)


def is_broker_socket(address) -> bool:
    if not isinstance(address, (str, bytes)):         # an (host, port) address
        return False
    path = _text(address)
    if not path:
        return False
    path = _absolute(path)
    return path == BROKER_SOCKET or os.path.realpath(path) == os.path.realpath(BROKER_SOCKET)


def is_system_tpm_tool(program) -> bool:
    path = _text(program)
    if path is None or not os.path.basename(path).startswith("tpm2"):
        return False
    if os.sep not in path:                            # found through PATH
        path = shutil.which(path) or os.path.join("/usr/bin", path)
    return os.path.realpath(path).startswith(_SYSTEM_PROGRAM_DIRS)


def forbidden(event: str, args: tuple) -> "str | None":
    """What the backstop refuses about one audit event, or None. Attempts nothing itself."""
    if not blocking():
        return None
    if event == "open" and is_device(args[0]):
        return f"open {args[0]!r}"
    if event == "socket.connect" and is_broker_socket(args[1]):
        return f"connect to {args[1]!r}"
    if event == "subprocess.Popen":                   # (executable, args, cwd, env)
        argv = args[1] if isinstance(args[1], (list, tuple)) else [args[1]]
        for program in [args[0], *argv[:1]]:
            if is_system_tpm_tool(program):
                return f"run {program!r}"
    if event in ("os.exec", "os.posix_spawn") and is_system_tpm_tool(args[0]):
        return f"run {args[0]!r}"
    return None


def _audit_hook(event, args):
    if event in ("open", "socket.connect", "subprocess.Popen", "os.exec", "os.posix_spawn"):
        what = forbidden(event, args)
        if what is not None:
            raise RealHardwareBlocked(errno.EACCES, f"the tests may not reach real hardware: {what}")


_NO_BROKER = "the tests may not reach the real TPM broker"


def _wrap_socket():
    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex

    def connect(self, address):
        if blocking() and is_broker_socket(address):
            raise FileNotFoundError(errno.ENOENT, _NO_BROKER)
        return real_connect(self, address)

    def connect_ex(self, address):
        if blocking() and is_broker_socket(address):
            return errno.ENOENT
        return real_connect_ex(self, address)

    socket.socket.connect, socket.socket.connect_ex = connect, connect_ex


def _wrap_glob():
    real_glob = glob.glob

    def isolated_glob(pathname, *args, **kwargs):     # how python-fido2 lists the HID devices
        path = _text(pathname)
        if blocking() and path is not None and path.startswith(DEVICE_PREFIXES):
            return []
        return real_glob(pathname, *args, **kwargs)

    glob.glob = isolated_glob


def _wrap_access():
    real_access = os.access

    def access(path, mode, *args, **kwargs):          # how a direct TPM backend is chosen
        if blocking() and is_device(path):
            return False
        return real_access(path, mode, *args, **kwargs)

    # Code asks these sets whether os.access takes dir_fd= and so on: the wrapper takes whatever the real one does.
    for supported in (os.supports_dir_fd, os.supports_effective_ids, os.supports_follow_symlinks):
        if real_access in supported:
            supported.add(access)
    os.access = access


def install() -> None:
    """Idempotent. There is no uninstall (an audit hook cannot be removed): see real_hardware()."""
    global _installed
    if _installed:
        return
    _installed = True
    _wrap_socket()
    _wrap_glob()
    _wrap_access()
    sys.addaudithook(_audit_hook)
