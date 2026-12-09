"""Gives this account another home directory in the password database, for the tests: cryptoluggage keeps files at a
place derived from it and from no environment variable (the web UI luggage of `cl gui` and the machine's records about
it), so redirecting HOME and XDG_CONFIG_HOME is not enough to keep the tests off the real ones. Only the tests read the
variable below; the library has no such override.

It also refuses any access to the real ~/.config/cryptoluggage (RealUserFolderTouched), looking at it included, and
writes each refusal down, so that a run fails also when the code under test swallowed the error (see conftest).

Installed by isolated_env (this process) and by child_isolation/sitecustomize.py (the Python processes the tests
start). Standard library only."""
import os
import sys

VARIABLE = "CRYPTOLUGGAGE_TEST_ACCOUNT_HOME"
REFUSED_LOG_VARIABLE = "CRYPTOLUGGAGE_TEST_REFUSED_LOG"        # the file the refusals are written to
# a child that was given no scratch home must not fall back to the real one
_NOWHERE = "/nonexistent/cryptoluggage-test-account-home"
_installed = False

# the real per-user folder, from the password database before it is redirected; None until install(), or without one
real_folder = None
# Test seam: directories treated like the real one, so that the refusal can be checked without naming that one. Their
# refusals are not written down.
extra_forbidden = set()

# the audit events whose arguments are paths: how many of the leading arguments are
_PATH_EVENTS = {"open": 1, "sqlite3.connect": 1, "os.remove": 1, "os.rename": 2, "os.mkdir": 1, "os.rmdir": 1,
                "os.link": 2, "os.symlink": 2, "os.chmod": 1, "os.chown": 1, "os.listdir": 1, "os.scandir": 1,
                "os.truncate": 1, "os.utime": 1, "shutil.rmtree": 1, "shutil.move": 2, "shutil.copyfile": 2}


class RealUserFolderTouched(PermissionError):
    """A test, or what it runs, reached for the developer's real per-user folder."""


def _inside(value, folders) -> "str | None":
    try:
        value = os.fsdecode(os.fspath(value))
    except TypeError:                   # a file descriptor, or no path at all
        return None
    if "\0" in value:
        return None
    if value.startswith("file:"):       # an sqlite3 URI
        value = value[5:].split("?")[0]
    try:
        value = os.path.abspath(value)  # by name only: nothing there is looked at
    except OSError:
        return None
    return next((f for f in folders if f is not None and (value == f or value.startswith(f + os.sep))), None)


def _refuse(what: str, value) -> None:
    """Raises when `value` names something in a forbidden folder."""
    if _inside(value, [real_folder]) is not None:
        log = os.environ.get(REFUSED_LOG_VARIABLE)
        if log:
            with open(log, "a") as handle:
                handle.write(f"{what} {os.fsdecode(os.fspath(value))!r} (process {os.getpid()}: {sys.argv[:3]}) TEST={os.environ.get('PYTEST_CURRENT_TEST')}\n")
    elif not extra_forbidden or _inside(value, list(extra_forbidden)) is None:
        return
    raise RealUserFolderTouched(13, f"the tests may not touch the real per-user folder ({what})")


def _hook(event, args) -> None:
    count = _PATH_EVENTS.get(event)
    if count:
        for value in args[:count]:
            _refuse(event, value)


def _watch(name: str) -> None:
    """stat and lstat raise no audit event: wrapped, so that even looking is refused."""
    real = getattr(os, name)

    def watched(path, *args, **kwargs):
        if kwargs.get("dir_fd") is None:
            _refuse("os." + name, path)
        return real(path, *args, **kwargs)

    for supported in (os.supports_dir_fd, os.supports_effective_ids, os.supports_follow_symlinks, os.supports_fd):
        if real in supported:
            supported.add(watched)
    setattr(os, name, watched)


def install() -> None:
    global _installed, real_folder
    try:
        import pwd
    except ImportError:                 # no password database (Windows): nothing is derived from it
        return
    if _installed:
        return
    _installed = True
    real = pwd.getpwuid
    try:
        home = real(os.getuid()).pw_dir
    except KeyError:
        home = None
    if home and os.path.isabs(home):
        real_folder = os.path.normpath(os.path.join(home, ".config", "cryptoluggage"))

    def getpwuid(uid):
        entry = real(uid)
        if uid != os.getuid():
            return entry
        fields = list(entry)
        fields[5] = os.environ.get(VARIABLE) or _NOWHERE
        return pwd.struct_passwd(fields)

    pwd.getpwuid = getpwuid
    sys.addaudithook(_hook)
    for name in ("stat", "lstat"):
        _watch(name)
