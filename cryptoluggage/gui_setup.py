# -*- coding: utf-8 -*-
"""Setting up (`cl gui setup`) and resetting (`cl gui reset`) the web UI luggage of `cl gui`, in the terminal only
(see doc/gui-design.md).

The web server never creates or replaces that luggage: whoever reaches its port could otherwise set it up and get a
session. Setting it up takes a terminal on this machine, as `cl gui setup`, as the first `cl gui`, or as part of
`cl tray install`.

The luggage is built as a draft in a private directory next to its final place and only then given its name, with a
call that cannot replace anything (see publish_new). So a running `cl gui` never sees a half-made one, a failed set-up
leaves nothing behind, and nothing that exists is ever overwritten.

Only `cl gui reset` removes an existing one, after a typed word: it is moved out of the way when the new one is ready,
and deleted only once the new one has its name; whatever fails before that puts it back.

The GUI's setup has one place per account, which no environment variable moves (see gui_place.py), so neither command
needs to be told where it is.
"""
import collections
import contextlib
import os
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

import cryptoluggage
from cryptoluggage import gui_place, hostos
from cryptoluggage.luggage import (_SQLITE_SIDE_SUFFIXES, _note_gui_luggage, _occupied_for_a_new_file,
                                   _rollback_detector_path_for, _witness_new_luggage_ids, public_luggage_id,
                                   publish_new_file)

# The ways the GUI can be unlocked that a terminal can set up (a browser passkey needs the browser, so it is not one).
KINDS = (
    ("password", "you type a passphrase in the page"),
    ("fido2-nopin", "touch a FIDO2 security key"),
    ("fido2-pin", "touch a FIDO2 security key and type its PIN"),
    ("tpm-machine", "opens by itself with this machine's TPM (stops after a firmware change)"),
    ("tpm-os", "opens by itself with this machine's TPM (stops after a bootloader or Secure Boot change)"),
    ("none", "opens by itself, nothing to type"),
)

# Exit status of `cl gui` when there is no GUI luggage and no terminal to set one up in (EX_CONFIG). The user service
# does not restart on it (RestartPreventExitStatus), so it cannot loop.
EXIT_NO_GUI = 78

# What a GUI that opens without typing gives away, said wherever one is chosen.
AUTOMATIC_ACCESS = (
    "• Anyone who can reach the GUI's port gets in without typing: not just this account, but also other accounts on "
    "this machine and sandboxed apps that have network access.\n"
    "• Whoever gets in can read and overwrite your files as you, and open luggages that need no typing.")


def gui_warning(kind: str) -> str:
    """The warning shown before the GUI is set up to be unlocked in the way `kind` ("password": no warning)."""
    if kind == "none":
        return "The GUI will open by itself, with no passphrase.\n" + AUTOMATIC_ACCESS
    again = ("the GUI cannot be unlocked: set it up again with `cl gui reset` in a terminal. Your luggages are not "
             "affected.")
    if kind in ("tpm-machine", "tpm-os"):
        lapse = ("If the TPM is reset or the firmware changes" if kind == "tpm-machine"
                 else "If the TPM is reset or the boot chain (bootloader, Secure Boot) changes")
        return ("The GUI will open by itself, unlocked by this machine's TPM.\n" + AUTOMATIC_ACCESS
                + f"\n• {lapse}, {again}")
    who = ("Anyone who can touch the plugged-in key can open the GUI (no PIN)." if kind == "fido2-nopin"
           else "Anyone with the plugged-in key and its PIN can open the GUI.")
    return f"The GUI will be unlocked with this security key.\n• {who}\n• If the key is lost or reset, {again}"


class SetupError(Exception):
    """The GUI luggage was not set up, reset or opened; the message says why. Nothing new is left behind."""


def is_interactive() -> bool:
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except (AttributeError, ValueError, OSError):
        return False


# --- the commands the user is told to type ------------------------------------------------------------------------

def cl_command() -> list:
    """The command words that run the `cl` in use: the `cl` script this process was started with, else this
    interpreter running the package (-P: without the current directory on the module path)."""
    appimage = os.environ.get("APPIMAGE")      # run from the AppImage: its file is the command (sys.argv[0] is inside its mount)
    if appimage and os.path.isfile(appimage) and os.access(appimage, os.X_OK):
        return [os.path.abspath(appimage)]
    if hostos.is_windows() and getattr(sys, "frozen", False):
        return [sys.executable]                  # a bundled cl.exe: the program itself, there is no interpreter to run it
    started = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    name = os.path.basename(started)
    if hostos.is_windows():
        name = name[:-4] if name.lower().endswith(".exe") else name       # the script launcher is cl.exe
    if name == "cl" and os.path.isfile(started) and os.access(started, os.X_OK):
        return [started]
    return [sys.executable, *(["-P"] if sys.version_info >= (3, 11) else []), "-m", "cryptoluggage"]


def shell_word(path: str) -> str:
    """`path` as one quoted shell word. Under the account's home directory it is written `~/...` (what a shell of the
    user expands to that very directory), so that it does not carry the user name: the GUI's public gate state shows it
    to any local client. On Windows the word is quoted for cmd.exe and PowerShell, and the profile is not abbreviated."""
    if hostos.is_windows():
        return subprocess.list2cmdline([path])
    account = (gui_place.account_home() or "").rstrip(os.sep)
    if account and os.path.isabs(account) and path.startswith(account + os.sep):
        return "~/" + shlex.quote(path[len(account) + 1:].lstrip(os.sep))
    return shlex.quote(path)


def _found_as_plain_cl(program: str) -> bool:
    """Whether typing `cl` runs `program` in an ordinary terminal of the user. This process cannot see that terminal's
    PATH (a service's own, or an activated virtual environment's, says nothing about it), so only the places that are
    on it as a rule count; anywhere else, the full name is shown too."""
    if hostos.is_windows():
        found = shutil.which("cl")           # the PATH of this process: a service has the user's too
    else:
        places = ["/usr/local/bin", "/usr/bin", "/bin"]
        account = gui_place.account_home()
        if account:
            places.insert(0, os.path.join(account, ".local", "bin"))
        found = shutil.which("cl", path=os.pathsep.join(places))
    try:
        return found is not None and os.path.samefile(found, program)
    except OSError:
        return False


def program_to_type() -> "str | None":
    """What to type in place of `cl` where plain `cl` is not found (a virtual environment, a source tree): the full
    program, as shell words. None when plain `cl` is expected to work, or when the name is not text."""
    command = cl_command()
    if len(command) == 1 and _found_as_plain_cl(command[0]):
        return None
    words = " ".join([shell_word(command[0]), *(shlex.quote(word) for word in command[1:])])
    return words if words.isprintable() else None


def command_to_type(words: str) -> str:
    """The lines that tell the user to type `cl <words>`."""
    program = program_to_type()
    other = "" if program is None else f"\n  (if your terminal does not find cl: {program} {words})"
    return f"  cl {words}{other}"


# --- what is at the GUI's place ---------------------------------------------------------------------------------

def _shown(path: str) -> str:
    """`path` as it can be printed: nothing in it may steer the terminal."""
    return path if path.isprintable() else ascii(path)


def _really(path: str) -> "str | None":
    """Where `path` leads, when a link on the way makes that another name."""
    real = os.path.realpath(path)
    return None if real == os.path.normpath(path) else real


Found = collections.namedtuple("Found", ("path", "identity", "luggage_id", "problem"))
Found.__doc__ = """What examine() saw at `path`: identity is (device, inode); problem is None for a file that is a
Luggage of this user's, else why `cl gui reset` does not remove it."""


def examine(path: str) -> "Found | None":
    """What is at `path` (None: nothing). Only a regular file, never one reached through a link as the last step, is
    read. A GUI luggage cannot be told from another Luggage without unlocking it: what makes it one is its place."""
    def found(problem, info=None, luggage_id=None):
        return Found(path, None if info is None else (info.st_dev, info.st_ino), luggage_id, problem)
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as ex:
        return found(f"cannot be looked at ({ex.strerror or ex})")
    if stat.S_ISLNK(info.st_mode):
        return found("is a symbolic link", info)
    if not stat.S_ISREG(info.st_mode):
        return found("is not a regular file", info)
    try:
        if not hostos.owned_by_this_user(info) or not hostos.owned_by_this_user(os.stat(os.path.dirname(path))):
            return found("belongs to another user, or its directory does", info)
        luggage_id = public_luggage_id(path)
    except Exception as ex:
        return found(f"cannot be read as a Luggage ({type(ex).__name__}: {ex})", info)
    return found(None, info, luggage_id)


# --- creation -----------------------------------------------------------------------------------------------------

_STAGING_PREFIX = gui_place.STAGING_PREFIX   # of the private directory next to the GUI luggage that a creation works in
_ASIDE_NAME = "previous-webui.lug"         # in it: the old GUI luggage, while `cl gui reset` puts the new one in place


def _set_aside(directory: str) -> list:
    """The old GUI setups that a reset moved out of the way in `directory` and that are still there."""
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    found = [os.path.join(directory, name, _ASIDE_NAME) for name in sorted(names) if name.startswith(_STAGING_PREFIX)]
    return [path for path in found if os.path.lexists(path)]


def _say_set_aside(path: str) -> None:
    """Where the old GUI setups are that were moved away from `path` and are still there: a reset that was killed, or
    could not put its old one back, leaves it so. Only said: such a file is never moved or deleted for the user."""
    for kept in _set_aside(os.path.dirname(path)):
        print("Note: a GUI setup that a `cl gui reset` set aside is still there (left by one that was cut short, or in "
              f"use by one that is running right now):\n  {_shown(kept)}\n"
              f"It is never moved or deleted for you. To have it back, move it to {_shown(path)} yourself, after "
              "looking at what is there; if you do not need it, delete it.")


class Created:
    """A GUI luggage this process has just made: what undo() may remove, and nothing else."""

    def __init__(self, path, luggage_id, made_directories):
        self.path, self.luggage_id, self.made_directories = path, luggage_id, made_directories

    def undo(self) -> None:
        """Does no harm when the luggage was never published, or has been undone already."""
        try:
            # only a regular file is read: opening a FIFO would block
            ours = stat.S_ISREG(os.lstat(self.path).st_mode) and public_luggage_id(self.path) == self.luggage_id
        except Exception:
            ours = False                  # gone, or not the file that was made: left alone
        if ours:
            os.remove(self.path)
        _forget_local_state(self.path, self.luggage_id)
        _remove_empty(self.made_directories)


def _forget_local_state(path: str, luggage_id) -> None:
    """The machine's local records about a luggage this process made for `path` and is removing."""
    if not luggage_id:
        return
    from cryptoluggage.tpm_keyslot import _auth_secret_path
    _note_gui_luggage(path, luggage_id)         # also one that was never opened: its records' place is the GUI's
    paths = [_rollback_detector_path_for(luggage_id)]
    state = _auth_secret_path(luggage_id, session=False, create=False)
    paths += [state, state + ".lock"]
    for path in paths:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass


def _make_directories(directory: str) -> list:
    """Create `directory` (0700) and what is missing above it; returns what was made, deepest first."""
    missing, current = [], directory
    while current and not os.path.lexists(current):
        missing.append(current)
        current = os.path.dirname(current)
    made = []
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o700)
            made.insert(0, path)
        except FileExistsError:
            pass
    return made


def _remove_empty(directories: list) -> None:
    for path in directories:
        try:
            os.rmdir(path)            # refuses a directory that has anything in it
        except OSError:
            pass


def publish_new(draft: str, path: str) -> None:
    """Give the finished draft the GUI luggage's name, never replacing anything (see luggage.publish_new_file)."""
    try:
        publish_new_file(draft, path)
    except FileExistsError:
        raise SetupError(f"{path} exists already; it is never overwritten.")


def _refuse_occupied(path: str) -> None:
    taken = _occupied_for_a_new_file(path)
    if taken == path:
        raise SetupError(f"{path} exists already; it is never overwritten.")
    if taken is not None:
        # sqlite would apply a leftover journal to the new file; it is not ours to delete.
        raise SetupError(f"{taken} is left over from an earlier file at that place. Remove it (after making sure "
                         "nothing uses it), then try again.")


def _say(text: str) -> None:
    """print() for a clean-up: a terminal that has gone away (SIGHUP) makes printing fail, which must not cut it short."""
    with contextlib.suppress(OSError, ValueError):
        print(text)


def _remove_staging(staging: str) -> None:
    """Remove the draft's directory, one of our own made just before; says so when that is not possible."""
    if not os.path.lexists(staging):
        return
    try:
        shutil.rmtree(staging)
    except OSError as ex:
        _say(f"Could not remove {staging} ({ex.strerror or ex}): delete it by hand.")


def available_kinds() -> tuple:
    """KINDS, less the ones this operating system cannot do (a TPM on Windows)."""
    return tuple(entry for entry in KINDS if not (hostos.is_windows() and entry[0].startswith("tpm")))


def ask_kind() -> str:
    from cryptoluggage.__main__ import _ask_line
    kinds = available_kinds()
    print("Set up the GUI (cl gui) of this machine. How will it be unlocked?")
    for number, (kind, text) in enumerate(kinds, 1):
        print(f"  {number}  {kind:12} {text}")
    names = [kind for kind, _ in kinds]
    while True:
        answer = _ask_line("Way to unlock", note=f"1-{len(kinds)} or its name; empty cancels").strip().lower()
        if not answer:
            raise SetupError("Cancelled.")
        if answer in names:
            return answer
        if answer.isdigit() and 1 <= int(answer) <= len(names):
            return names[int(answer) - 1]
        print(f"Not one of the choices: {answer!r}.")


def _confirm_automatic() -> None:
    from cryptoluggage import __main__ as cli
    cli._print_message_box(gui_warning("none"), style="", title="Warning")
    if cli.prompt_toolkit.prompt(cli._confirm_prompt("OPEN")) != "OPEN":
        raise SetupError("Typed text did not match.")


def _make_with_passphrase(draft: str, passphrase: bytearray, ids: list) -> None:
    with _witness_new_luggage_ids(ids):         # known before the file exists: nothing of it can be left unrecorded
        cryptoluggage.Luggage.create_new(path=draft, passphrase=bytearray(passphrase)).close()
    ids.append(public_luggage_id(draft))
    cryptoluggage.Luggage(path=draft, passphrase=bytearray(passphrase), try_fido2=False, try_tpm=False).close()


def _make_draft(draft: str, kind: str, ids: list) -> None:
    """Create the luggage at `draft` in the way `kind`, leave it closed and proven to open that way. Appends its
    luggage_id to `ids` as soon as there is one."""
    from cryptoluggage import __main__ as cli
    if kind == "password":
        passphrase = cli.getpass_bytes("Passphrase for the GUI (empty: no passphrase): ")
        again = bytearray()
        try:
            if passphrase:
                cli.print_strength_bar(passphrase)
                again = cli.getpass_bytes("Confirm passphrase: ")
                if again != passphrase:
                    raise SetupError("The passphrases do not match.")
            else:
                _confirm_automatic()
            _make_with_passphrase(draft, passphrase, ids)
        finally:
            cli.zero_bytearray(passphrase)
            cli.zero_bytearray(again)
    elif kind == "none":
        _confirm_automatic()
        _make_with_passphrase(draft, bytearray(), ids)
    elif kind in ("fido2-nopin", "fido2-pin", "tpm-machine", "tpm-os"):
        keyslot, mode = ("fido" if kind.startswith("fido2") else "tpm"), kind.split("-")[1]
        try:
            # the CLI's flow of `cl create`: its touch or typed HARDWARE confirmation, with the GUI's own warning
            luggage = cli._create_hardware_only_luggage(draft, keyslot, mode, False, warning=gui_warning(kind),
                                                       created_ids=ids)
        except SystemExit:
            raise SetupError("The hardware keyslot was not set up (see above).")
        luggage.close()
    else:
        raise SetupError(f"Unknown way to unlock: {kind!r}.")


def _refuse_changed(path: str, old: Found, name: str = None) -> None:
    """SetupError unless `path` still holds the very file `old` describes. `name`: what to call it."""
    now = examine(path)
    if now is None or now.problem is not None or (now.identity, now.luggage_id) != (old.identity, old.luggage_id):
        raise SetupError(f"{_shown(name or path)} changed meanwhile: it is not the file that was there when you were "
                         "asked.")


def _refuse_side_files(path: str) -> None:
    for suffix in _SQLITE_SIDE_SUFFIXES:
        if os.path.lexists(path + suffix):
            # sqlite would apply it to the new file; it is not ours to delete.
            raise SetupError(f"{_shown(path + suffix)} is there: the GUI may be writing to its setup right now (lock "
                             "it and try again), or it is left over from a crash (then remove it yourself, after "
                             "making sure nothing uses it).")


def _put_back(aside: str, path: str) -> bool:
    """Give what was moved to `aside` its name `path` again, never replacing anything. False when that cannot be done."""
    try:
        mode = os.lstat(aside).st_mode
        if stat.S_ISLNK(mode):
            os.symlink(os.readlink(aside), path)
        elif stat.S_ISREG(mode):
            publish_new_file(aside, path)
        else:
            return False
    except OSError:
        return False
    with contextlib.suppress(OSError):
        os.remove(aside)
    return True


@contextlib.contextmanager
def _uninterrupted():
    """A second Ctrl+C, SIGTERM or SIGHUP must not cut a clean-up short. Ctrl+C is dropped. A SIGTERM or SIGHUP is held:
    once the clean-up is over it is delivered to whatever handled it before."""
    held, previous = [], {}

    def hold(signum, frame):
        if signum != signal.SIGINT and signum not in held:
            held.append(signum)
    try:
        for name in ("SIGINT", "SIGTERM", "SIGHUP"):
            number = getattr(signal, name, None)
            if number is not None:
                try:
                    previous[number] = signal.signal(number, hold)
                except ValueError:                  # not the main thread
                    pass
        yield
    finally:
        for number, handler in previous.items():
            if handler is not None:
                signal.signal(number, handler)
        if held:
            with contextlib.suppress(OSError, ValueError):
                sys.stdout.flush()                  # the default action ends the process without doing it
            for number in held:
                signal.raise_signal(number)


def _roll_back(path, created, ids, made, staging, aside) -> None:
    """After a failed or interrupted creation: remove what it made, and put a moved-away old GUI luggage back."""
    if aside is not None and not os.path.lexists(aside) and created is not None:
        now = examine(path)
        if now is not None and (now.problem is not None or now.luggage_id == created.luggage_id):
            # Interrupted just after the old one was deleted: the new one stays. Also when it cannot be read just now
            # (a server may be writing to it): never end up with neither.
            _remove_staging(staging)
            return
    kept = None
    if created is not None:
        try:
            created.undo()                      # removes `path` only if it is the luggage made here
        except OSError as ex:
            kept = created.luggage_id           # still there: its local records stay with it
            _say(f"Could not remove {path} ({ex.strerror or ex}): delete it by hand.")
    stranded = aside is not None and os.path.lexists(aside) and not _put_back(aside, path)
    for luggage_id in set(ids) - {kept}:
        _forget_local_state(path, luggage_id)
    if stranded:                                # its directory must stay: remove only the new one's draft
        draft = os.path.join(staging, os.path.basename(path))
        for suffix in ("",) + _SQLITE_SIDE_SUFFIXES:
            with contextlib.suppress(OSError):
                os.remove(draft + suffix)
        _say(f"YOUR OLD GUI SETUP COULD NOT BE PUT BACK. It is kept, unchanged, at:\n  {_shown(aside)}\n"
             f"Move it back to {_shown(path)} yourself, after looking at what is there now.")
    elif staging is not None:
        _remove_staging(staging)
    _remove_empty(made)


def create_gui_luggage(path: str, record=None, replacing: "Found | None" = None) -> Created:
    """Ask how the GUI is to be unlocked and make its luggage at `path`. Needs a terminal. On any failure, a Ctrl+C
    included, nothing new is left behind and what existed is as it was.

    Without `replacing`, `path` must be free. With it (`cl gui reset`, after its confirmation), `path` must hold the
    file `replacing` describes: that one stays where it is until the new one is ready, is then moved out of the way, and
    is deleted only once the new one has the name. Nothing is ever written over.

    :param record: given the Created BEFORE the luggage can be at `path`, so that whoever may still have to undo it
        (a Ctrl+C just as it is published or returned) can: its undo() does nothing to any other file. Not to be
        undone when `replacing`: the old one may be gone by then."""
    path = os.path.abspath(path) if replacing is None else replacing.path

    def refuse_unexpected():
        if replacing is None:
            _refuse_occupied(path)
        else:
            _refuse_side_files(path)            # first: with a journal there the file may not even be readable
            _refuse_changed(path, replacing)

    refuse_unexpected()
    directory = os.path.dirname(path)
    made, ids, staging, created, aside = [], [], None, None, None
    try:
        made = _make_directories(directory)
        info = os.stat(directory)
        if not hostos.owned_by_this_user(info):          # its owner could replace the file
            raise SetupError(f"{directory} belongs to another user, so nothing is created there.")
        kind = ask_kind()
        if info.st_mode & 0o077 and not hostos.is_windows():     # (Windows has no such bits to tighten: see hostos)
            os.chmod(directory, 0o700)
        staging = tempfile.mkdtemp(prefix=_STAGING_PREFIX, dir=directory)
        draft = os.path.join(staging, os.path.basename(path))
        old_umask = os.umask(0o077)
        try:
            _make_draft(draft, kind, ids)
        finally:
            os.umask(old_umask)
        os.chmod(draft, 0o600)
        refuse_unexpected()
        created = Created(path, ids[-1], made)       # on record before the file can be at `path`
        if record is not None:
            record(created)
        if replacing is not None:
            aside = os.path.join(staging, _ASIDE_NAME)
            os.rename(path, aside)                   # whatever is there at this instant: looked at before anything else
            _refuse_changed(aside, replacing, name=path)
            _refuse_occupied(path)
        publish_new(draft, path)
        if aside is None:
            _remove_staging(staging)
        else:
            os.remove(aside)                         # only now, with the new one in place, the old one goes
    except BaseException:
        with _uninterrupted():
            _roll_back(path, created, ids, made, staging, aside)
        raise
    if aside is not None:
        _remove_staging(staging)
    return created


def check_gui_opens(path: str) -> str:
    """Unlock the existing GUI luggage at `path`, which proves it works; it is not changed in any other way and never
    replaced. Returns a line saying how that went; raises SetupError when it does not open. A luggage that only a
    browser can unlock (a passkey) cannot be checked here, and the line says so."""
    from cryptoluggage import __main__ as cli
    in_use = (f"{path} is open in a running `cl gui`: lock the GUI there, then run this again.")
    counts = cryptoluggage.Luggage.public_keyslot_counts(path)
    if counts is None:
        raise SetupError(f"{path} cannot be read as a Luggage.")
    if set(counts) == {"passkey"}:
        return (f"Kept the GUI's setup at {path}. It opens with a passkey only, which a terminal may not be able to "
                "use: it was NOT checked that it opens.")
    if "passphrase" in counts:
        try:
            cryptoluggage.Luggage(path=path, passphrase=bytearray(), try_fido2=False, try_tpm=False).close()
            return f"Kept the GUI's setup at {path} (checked: it opens)."
        except cryptoluggage.BadPasswordOrCorruptedException:
            pass
        except cryptoluggage.LuggageInUseError:
            raise SetupError(in_use)
        except Exception as ex:
            raise SetupError(f"{path} did not open: {type(ex).__name__}: {ex}")
    if not is_interactive():
        raise SetupError(f"Checking that {path} opens needs a terminal.")
    print(f"The GUI is set up already ({path}). Unlock it once to check that it works.")
    try:
        luggage = cli._open_luggage_or_exit(path)
    except SystemExit:
        raise SetupError(f"{path} did not open; it was left as it is.")
    luggage.close()
    return f"Kept the GUI's setup at {path} (checked: it opens)."


def _identity_of(path: str) -> "tuple | None":
    try:
        info = os.lstat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def _say_what_is_left(path: str, old: Found, new_id: "str | None") -> bool:
    """After a reset that did not end normally: what is at `path` now, and where a set-aside old setup is. True when
    what is at `path` is the new setup."""
    now = examine(path)
    if now is not None and new_id is not None and now.luggage_id == new_id:
        removed = all(_identity_of(kept) != old.identity for kept in _set_aside(os.path.dirname(path)))
        print(f"The NEW GUI setup is in place: {_shown(path)}." + (" The old one has been removed." if removed else ""))
        _say_set_aside(path)
        return True
    same_file = now is not None and now.identity == old.identity
    if now is not None and (
            (same_file and (now.problem is not None or old.luggage_id is None))      # (or cannot be read just now)
            or (now.problem is None and old.luggage_id is not None and now.luggage_id == old.luggage_id)):
        print(f"Your old GUI setup is still in place, unchanged: {_shown(path)}")
    elif now is None:
        print(f"There is NO GUI setup at {_shown(path)} now.")
    else:
        print(f"What is at {_shown(path)} now is not what this reset started with; it was left as it is.")
    _say_set_aside(path)
    return False


def set_up_new(path: str, replacing: "Found | None" = None) -> bool:
    """create_gui_luggage for the command line: prints the outcome, returns whether the new GUI is set up now."""
    records = []
    done = "set up" if replacing is None else "reset"

    def left() -> bool:
        return replacing is not None and _say_what_is_left(
            replacing.path, replacing, records[-1].luggage_id if records else None)
    try:
        create_gui_luggage(path, record=records.append, replacing=replacing)
    except SetupError as ex:
        print(f"The GUI was NOT {done}. {ex}")
        return left()
    except (KeyboardInterrupt, EOFError):
        if replacing is not None:
            print("\nInterrupted.")
            return left()
        try:
            for created in records:                 # also an interruption on the way out of the creation
                created.undo()
        except OSError as ex:
            print(f"\nInterrupted, and {path} could not be removed ({ex.strerror or ex}): delete it by hand.")
            return False
        print("\nThe GUI was NOT set up (interrupted).")
        return False
    except Exception as ex:
        if replacing is None:
            raise
        print(f"The GUI reset failed: {type(ex).__name__}: {ex}")
        return left()
    print(f"The GUI is set up: {_shown(path)}")
    return True


SETUP_USAGE = "Usage: cl gui setup"
RESET_USAGE = "Usage: cl gui reset"


def gui_path() -> str:
    """The GUI luggage's one place, an older manager.lug there renamed to it.

    :raises gui_place.NoAccountHome: when it cannot be told where that is."""
    from cryptoluggage import web
    path = web.default_webui_path()
    web._migrate_old_name(path)
    return path


def _refuse_arguments(argv, usage: str) -> bool:
    if argv:
        print(f"Unknown argument {argv[0]!r}. {usage}")
    return bool(argv)


def _say_it_is_used() -> None:
    print("A running `cl gui` uses it at once: reload its page. Otherwise start `cl gui`.")


def _print_service_hint() -> None:
    from cryptoluggage import tray_service
    hint = tray_service.restart_hint()
    if hint:
        print(hint)


def main(argv) -> int:
    """`cl gui setup`."""
    if _refuse_arguments(argv, SETUP_USAGE):
        return 2
    if not is_interactive():
        print("cl gui setup asks how the GUI is to be unlocked, so it must be run in a terminal.")
        return 1
    try:
        path = gui_path()
    except gui_place.NoAccountHome as ex:
        print(f"The GUI was NOT set up. {ex}")
        return 1
    _say_set_aside(path)
    if os.path.lexists(path):
        print(f"The GUI is set up already; it is never overwritten:\n  {_shown(path)}\nTo set it up anew, type:\n"
              + command_to_type("gui reset"))
        return 1
    print(f"Setting up the GUI at {_shown(path)}")
    if not set_up_new(path):
        return 1
    _say_it_is_used()
    _print_service_hint()
    return 0


def _output_is_terminal() -> bool:
    try:
        return sys.stdout is not None and sys.stdout.isatty()
    except (AttributeError, ValueError, OSError):
        return False


def _confirm_reset(old: Found) -> None:
    """The exact path of what is about to go, and the typed word."""
    from cryptoluggage import __main__ as cli
    print("\ncl gui reset removes this GUI setup and sets up a new one in its place:")
    print(f"  {_shown(old.path)}")
    real = _really(old.path)
    if real is not None:
        print(f"  (which is really {_shown(real)})")
    print("Lost with it: the GUI's list of recent luggages, pins and settings. Your luggages and their keys are not "
          "affected.\nIt is removed only once the new one is ready.")
    if cli.prompt_toolkit.prompt(cli._confirm_prompt("RESET")) != "RESET":
        raise SetupError("Typed text did not match.")


def reset_main(argv) -> int:
    """`cl gui reset`: remove the GUI's setup and set up a new one."""
    if _refuse_arguments(argv, RESET_USAGE):
        return 2
    if not (is_interactive() and _output_is_terminal()):
        print("cl gui reset removes the GUI's setup only after you type a word to confirm, so it must be run in a "
              "terminal. Nothing was changed.")
        return 1
    try:
        path = gui_path()
        _say_set_aside(path)
        old = examine(path)
        if old is not None:
            _refuse_side_files(old.path)        # first: a leftover journal also keeps the file from being read
        if old is not None and old.problem is not None:
            print(f"cl gui reset removes nothing here: {_shown(path)} {old.problem}.\nIf that is your GUI setup, "
                  "move it away yourself, then type:\n" + command_to_type("gui setup") + "\nNothing was changed.")
            return 1
        if old is None:
            print(f"There is no GUI setup at {_shown(path)}: nothing to remove. Setting one up there.")
        else:
            _confirm_reset(old)
    except (SetupError, gui_place.NoAccountHome) as ex:
        print(f"The GUI was NOT reset. {ex} Nothing was changed.")
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nThe GUI was NOT reset (interrupted). Nothing was changed.")
        return 1
    from cryptoluggage.tray_service import _Interruptible
    with _Interruptible():                      # a closed terminal also cleans up (and puts the old one back)
        if not set_up_new(path, replacing=old):
            return 1
        _say_it_is_used()
    _print_service_hint()
    return 0
