"""Gives this account another home directory in the password database, for the tests: cryptoluggage keeps one record at
a place derived from it and from no environment variable (gui_record.record_path), so redirecting HOME and
XDG_CONFIG_HOME is not enough to keep the tests off the real one. Only the tests read the variable below; the library
has no such override. Installed by isolated_env (this process) and by child_isolation/sitecustomize.py (the Python
processes the tests start). Standard library only."""
import os

VARIABLE = "CRYPTOLUGGAGE_TEST_ACCOUNT_HOME"
# a child that was given no scratch home must not fall back to the real one
_NOWHERE = "/nonexistent/cryptoluggage-test-account-home"
_installed = False


def install() -> None:
    global _installed
    try:
        import pwd
    except ImportError:                 # no password database (Windows): nothing is derived from it
        return
    if _installed:
        return
    _installed = True
    real = pwd.getpwuid

    def getpwuid(uid):
        entry = real(uid)
        if uid != os.getuid():
            return entry
        fields = list(entry)
        fields[5] = os.environ.get(VARIABLE) or _NOWHERE
        return pwd.struct_passwd(fields)

    pwd.getpwuid = getpwuid
