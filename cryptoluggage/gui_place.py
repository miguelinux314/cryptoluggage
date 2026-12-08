# -*- coding: utf-8 -*-
"""The one place of the web UI luggage of `cl gui`: <home>/.config/cryptoluggage/webui.lug, with <home> the home
directory that the password database gives the account. On Windows it is webui.lug in the account's local application
data folder (C:\\Users\\<name>\\AppData\\Local\\cryptoluggage), which the system gives (hostos), not roaming. No environment variable moves it (not HOME, not
XDG_CONFIG_HOME), so the server, the user service and any terminal of the user mean the same file, and `cl gui setup`
and `cl gui reset` find it from anywhere. The machine's local records about that luggage (the rollback record, the TPM
keyslot's local secret) are kept in the same directory (see luggage._local_state_dir); those of every other luggage
follow their own rules.

On a system with no password database that is not Windows the home directory is the one os.path.expanduser("~") gives.
"""
import os

from cryptoluggage import hostos

# of the private directory next to the web UI luggage in which `cl gui setup` and `cl gui reset` make a new one
STAGING_PREFIX = ".gui-setup-"
NAME = "webui.lug"


class NoAccountHome(OSError):
    """It cannot be told where the web UI luggage is; the message says why."""


def account_home() -> "str | None":
    """The home directory of this account, whatever HOME says; None when there is none."""
    if hostos.is_windows():
        home = hostos.windows_profile()
        return home if home and os.path.isabs(home) else None
    try:
        import pwd
    except ImportError:
        home = os.path.expanduser("~")
    else:
        try:
            home = pwd.getpwuid(os.getuid()).pw_dir
        except (AttributeError, KeyError, OSError):
            return None
    return home if home and os.path.isabs(home) else None


def directory() -> str:
    """The directory of the web UI luggage.

    :raises NoAccountHome: when the account has no home directory in the password database. Nothing else is used in its
      place: it would not be the same for every process of the user."""
    if hostos.is_windows():
        local = hostos.windows_local_app_data()
        if not local or not os.path.isabs(local):
            raise NoAccountHome("The system gives this account no local application data folder, so where the GUI's "
                                "setup is cannot be told.")
        return os.path.join(local, "cryptoluggage")
    home = account_home()
    if home is None:
        raise NoAccountHome("This account has no home directory in the password database, so where the GUI's setup "
                            "is cannot be told.")
    return os.path.join(home, ".config", "cryptoluggage")


def luggage_path() -> str:
    """:raises NoAccountHome: see directory()."""
    return os.path.join(directory(), NAME)


def holds(path) -> bool:
    """Whether `path` is where the web UI luggage is, or where a new one is being made for that place
    (<directory>/.gui-setup-*/webui.lug); links to a directory on the way are followed. Nothing is looked at unless the
    file's name is webui.lug."""
    path = os.fsdecode(path)
    if os.path.basename(path) != NAME:
        return False
    try:
        place = directory()
    except NoAccountHome:
        return False
    parent = os.path.realpath(os.path.dirname(path) or os.curdir)
    if os.path.basename(parent).startswith(STAGING_PREFIX):
        parent = os.path.dirname(parent)
    return parent == os.path.realpath(place)
