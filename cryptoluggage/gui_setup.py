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

Neither command needs to be told where the GUI is: see gui_record.py.
"""
import collections
import contextlib
import os
import shlex
import shutil
import signal
import stat
import sys
import tempfile

import cryptoluggage
from cryptoluggage import gui_record
from cryptoluggage.luggage import (_SQLITE_SIDE_SUFFIXES, _occupied_for_a_new_file, _rollback_detector_path_for,
                                   _witness_new_luggage_ids, public_luggage_id, publish_new_file)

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
    started = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if os.path.basename(started) == "cl" and os.path.isfile(started) and os.access(started, os.X_OK):
        return [started]
    return [sys.executable, *(["-P"] if sys.version_info >= (3, 11) else []), "-m", "cryptoluggage"]


def shell_word(path: str) -> str:
    """`path` as one quoted shell word. Under the account's home directory it is written `~/...` (what a shell of the
    user expands to that very directory), so that it does not carry the user name: the GUI's public gate state shows it
    to any local client."""
    account = (gui_record.account_home() or "").rstrip(os.sep)
    if account and os.path.isabs(account) and path.startswith(account + os.sep):
        return "~/" + shlex.quote(path[len(account) + 1:].lstrip(os.sep))
    return shlex.quote(path)


def _found_as_plain_cl(program: str) -> bool:
    """Whether typing `cl` runs `program` in an ordinary terminal of the user. This process cannot see that terminal's
    PATH (a service's own, or an activated virtual environment's, says nothing about it), so only the places that are
    on it as a rule count; anywhere else, the full name is shown too."""
    places = ["/usr/local/bin", "/usr/bin", "/bin"]
    account = gui_record.account_home()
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


# --- which GUI luggage --------------------------------------------------------------------------------------------

def record_location(webui_path: str, luggage_id: "str | None", said: "set | None" = None) -> None:
    """Put on record (see gui_record.py) that the GUI uses `webui_path`, with the environment of this process. Never
    fails: a record that cannot be written is only said.

    :param said: for a caller that tries again and again (the server): what has been said already, kept here, so that
        each distinct error is said once."""
    anchor = os.environ.get("CRYPTOLUGGAGE_ANCHOR_DIR") or None
    try:
        gui_record.write(_absolute(webui_path), None if anchor is None else _absolute(anchor), luggage_id)
    except OSError as ex:
        if said is not None:
            error = (type(ex).__name__, ex.errno, ex.strerror)     # not the file name: a draft's is new every time
            if error in said:
                return
            said.add(error)
        print(f"Note: where the GUI is could not be put on record ({ex}): `cl gui reset` run from a shell with other "
              "settings may not find it.", file=sys.stderr)


def record_location_unless_another(webui_path: str) -> None:
    """record_location for a GUI that no server is running yet, which must not displace what is on record about
    another GUI luggage that is there."""
    try:
        record = gui_record.read()
    except gui_record.RecordError:
        record = None
    if record is not None and os.path.lexists(record.webui_path) and not _same_place(record.webui_path, webui_path):
        return
    try:
        luggage_id = public_luggage_id(webui_path) if os.path.isfile(webui_path) else None
    except Exception:
        luggage_id = None
    record_location(webui_path, luggage_id)


def _absolute(path: str) -> str:
    # not normalised: ".." after a symbolic link must keep its meaning
    return path if os.path.isabs(path) else os.path.join(os.getcwd(), path)


def _same_place(one: str, other: str) -> bool:
    """Whether two paths name the same directory entry (links to a directory on the way are followed, a link as the
    file itself is not)."""
    def place(path):
        return os.path.realpath(os.path.dirname(_absolute(path))), os.path.basename(path)
    return place(one) == place(other)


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
        if info.st_uid != os.getuid() or os.stat(os.path.dirname(path)).st_uid != os.getuid():
            return found("belongs to another user, or its directory does", info)
        luggage_id = public_luggage_id(path)
    except Exception as ex:
        return found(f"cannot be read as a Luggage ({type(ex).__name__}: {ex})", info)
    return found(None, info, luggage_id)


class Place:
    """One path the GUI luggage may be at: why (`said`), and the record when it is the one the record names."""

    def __init__(self, path, said, record=None, explicit=False, shell_default=False):
        self.path, self.said, self.record = path, [said], record
        self.explicit, self.shell_default = explicit, shell_default

    def describe(self) -> str:
        found = examine(self.path)
        if found is None:
            state = "there is no file there"
        elif found.problem is not None:
            state = f"what is there {found.problem}"
        else:
            state = "a GUI setup is there"
            if _replaced(self.record, found):
                state += ", not the one that was recorded"
        real = _really(self.path)
        return (f"{_shown(self.path)}" + ("" if real is None else f"\n       (which is really {_shown(real)})")
                + f"\n       {'; '.join(self.said)}: {state}")


def _replaced(record, found) -> bool:
    return bool(record is not None and found is not None and found.problem is None and record.luggage_id is not None
                and record.luggage_id != found.luggage_id)


def find_places(config_home: "str | None" = None) -> tuple:
    """Where the GUI luggage that `cl gui setup` or `cl gui reset` is about may be: (places, why). With `why` None there
    is one place; otherwise it says why the user must say which of `places` is meant. Nothing is guessed.

    The places are the one on record (see gui_record.py) and this shell's own default; without a usable record, also
    the account's default. `config_home` (--config-home) names the place by itself."""
    from cryptoluggage import web
    try:
        record, unusable = gui_record.read(), None
    except gui_record.RecordError as ex:
        record, unusable = None, str(ex)
    if config_home is not None:
        path = os.path.join(os.path.abspath(os.path.expanduser(config_home)), "cryptoluggage", "webui.lug")
        web._migrate_old_name(path)
        named = record if record is not None and _same_place(record.webui_path, path) else None
        return [Place(path, "named by --config-home", named, explicit=True)], None
    if unusable is not None:
        print(f"Note: the record of where the GUI is cannot be used: {_shown(unusable)}.")
    default = _absolute(web.default_webui_path())
    web._migrate_old_name(default)
    places = []

    def add(path, said, **kwargs):
        for place in places:
            if _same_place(place.path, path):
                place.said.append(said)
                place.shell_default = place.shell_default or kwargs.get("shell_default", False)
                return place
        places.append(Place(path, said, **kwargs))
        return places[-1]

    if record is not None:
        add(record.webui_path, "on record as the GUI that last ran or was set up", record=record)
    add(default, "this shell's default", shell_default=True)
    account = gui_record.account_home()
    if record is None and account:
        other = os.path.join(account, ".config", "cryptoluggage", "webui.lug")
        if os.path.lexists(other):
            add(other, "your account's default")
    if len(places) == 1:
        return places, None
    if unusable is not None:
        return places, "Which GUI is meant cannot be told without the record."
    if record is None:
        there = [place for place in places if os.path.lexists(place.path)]
        if len(there) > 1:
            return places, "There is more than one GUI setup, and no record of which one the GUI uses."
        return there or [place for place in places if place.shell_default], None
    recorded = examine(record.webui_path)
    if recorded is None:
        return places, "The record may be out of date: there is no file where it says the GUI is."
    if _replaced(record, recorded):
        return places, "The record is out of date: the file where it says the GUI is has been replaced since."
    if os.path.lexists(default):
        return places, "The GUI on record and this shell's default are two different GUI setups."
    return places[:1], None


def _choose_place(places: list, why: "str | None") -> Place:
    from cryptoluggage.__main__ import _ask_line
    if why is None:
        return places[0]
    print(why)
    for number, place in enumerate(places, 1):
        print(f"  {number}  {place.describe()}")
    answer = _ask_line("Which one", note="its number; empty cancels").strip()
    if answer.isdigit() and 1 <= int(answer) <= len(places):
        return places[int(answer) - 1]
    raise SetupError("Cancelled." if not answer else f"Not one of the choices: {answer!r}.")


@contextlib.contextmanager
def _environment_of(place: Place):
    """The settings the GUI at `place` runs with, as far as they matter here: the machine's local records about its
    luggage (the TPM keyslot's among them) must be where that `cl gui` looks."""
    names = ("XDG_CONFIG_HOME", "CRYPTOLUGGAGE_ANCHOR_DIR")
    before = {name: os.environ.get(name) for name in names}

    def put(name, value):
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    try:
        put("XDG_CONFIG_HOME", os.path.dirname(os.path.dirname(place.path)))
        if place.record is not None:
            put("CRYPTOLUGGAGE_ANCHOR_DIR", place.record.anchor_dir)
        elif not (place.explicit or place.shell_default):
            put("CRYPTOLUGGAGE_ANCHOR_DIR", None)
        yield
    finally:
        for name, value in before.items():
            put(name, value)


# --- creation -----------------------------------------------------------------------------------------------------

_STAGING_PREFIX = ".gui-setup-"            # of the private directory next to the GUI luggage that a creation works in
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
        _forget_local_state(self.luggage_id)
        _remove_empty(self.made_directories)


def _forget_local_state(luggage_id) -> None:
    """The machine's local records about a luggage this process made and is removing."""
    if not luggage_id:
        return
    from cryptoluggage.tpm_keyslot import _auth_secret_path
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


def ask_kind() -> str:
    from cryptoluggage.__main__ import _ask_line
    print("Set up the GUI (cl gui) of this machine. How will it be unlocked?")
    for number, (kind, text) in enumerate(KINDS, 1):
        print(f"  {number}  {kind:12} {text}")
    names = [kind for kind, _ in KINDS]
    while True:
        answer = _ask_line("Way to unlock", note=f"1-{len(KINDS)} or its name; empty cancels").strip().lower()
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
        _forget_local_state(luggage_id)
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
        if info.st_uid != os.getuid():          # its owner could replace the file
            raise SetupError(f"{directory} belongs to another user, so nothing is created there. Check "
                             "XDG_CONFIG_HOME.")
        kind = ask_kind()
        if info.st_mode & 0o077:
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


SETUP_USAGE = "Usage: cl gui setup [--config-home <directory>]"
RESET_USAGE = "Usage: cl gui reset [--config-home <directory>]"


def _config_home_argument(argv, usage: str) -> tuple:
    """(exit status or None, the --config-home given or None)."""
    config_home = None
    arguments = list(argv)
    while arguments:
        word = arguments.pop(0)
        if word == "--config-home" and arguments:
            config_home = arguments.pop(0)
        elif word.startswith("--config-home="):
            config_home = word.split("=", 1)[1]
        else:
            print(f"Unknown argument {word!r}. {usage}")
            return 2, None
        if not config_home:
            print(f"--config-home needs a directory. {usage}")
            return 2, None
    return None, config_home


def _finish(place: Place) -> None:
    """What follows a new GUI setup at `place` (called in its environment)."""
    try:
        luggage_id = public_luggage_id(place.path)
    except Exception:
        luggage_id = None
    record_location(place.path, luggage_id)
    print("A running `cl gui` uses it at once: reload its page. Otherwise start `cl gui`.")


def _print_service_hint() -> None:
    from cryptoluggage import tray_service
    hint = tray_service.restart_hint()
    if hint:
        print(hint)


def main(argv) -> int:
    """`cl gui setup`."""
    status, config_home = _config_home_argument(argv, SETUP_USAGE)
    if status is not None:
        return status
    if not is_interactive():
        print("cl gui setup asks how the GUI is to be unlocked, so it must be run in a terminal.")
        return 1

    def already(places):
        where = "".join(f"\n  {_shown(place.path)}" for place in places)
        option = "" if config_home is None else f" --config-home {shlex.quote(config_home)}"
        print(f"The GUI is set up already; it is never overwritten:{where}\nTo set it up anew, type:\n"
              + command_to_type("gui reset" + option))
        return 1
    try:
        places, why = find_places(config_home)
        for place in places:
            _say_set_aside(place.path)
        if all(os.path.lexists(place.path) for place in places):
            return already(places)
        place = _choose_place(places, why)
        if os.path.lexists(place.path):
            return already([place])
    except SetupError as ex:
        print(f"The GUI was NOT set up. {ex}")
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nThe GUI was NOT set up (interrupted).")
        return 1
    with _environment_of(place):
        print(f"Setting up the GUI at {_shown(place.path)}")
        if not set_up_new(place.path):
            return 1
        _finish(place)
    _print_service_hint()
    return 0


def _output_is_terminal() -> bool:
    try:
        return sys.stdout is not None and sys.stdout.isatty()
    except (AttributeError, ValueError, OSError):
        return False


def _confirm_reset(old: Found, place: Place) -> None:
    """The exact path of what is about to go, and the typed word."""
    from cryptoluggage import __main__ as cli
    print("\ncl gui reset removes this GUI setup and sets up a new one in its place:")
    print(f"  {_shown(old.path)}")
    real = _really(old.path)
    if real is not None:
        print(f"  (which is really {_shown(real)})")
    if _replaced(place.record, old):
        print("  (it is not the file that was recorded there: it has been replaced since)")
    print("Lost with it: the GUI's list of recent luggages, pins and settings. Your luggages and their keys are not "
          "affected.\nIt is removed only once the new one is ready.")
    if cli.prompt_toolkit.prompt(cli._confirm_prompt("RESET")) != "RESET":
        raise SetupError("Typed text did not match.")


def reset_main(argv) -> int:
    """`cl gui reset`: remove the GUI's setup and set up a new one."""
    status, config_home = _config_home_argument(argv, RESET_USAGE)
    if status is not None:
        return status
    if not (is_interactive() and _output_is_terminal()):
        print("cl gui reset removes the GUI's setup only after you type a word to confirm, so it must be run in a "
              "terminal. Nothing was changed.")
        return 1
    try:
        places, why = find_places(config_home)
        for place in places:
            _say_set_aside(place.path)
        place = _choose_place(places, why)
        old = examine(place.path)
        if old is not None:
            _refuse_side_files(old.path)        # first: a leftover journal also keeps the file from being read
        if old is not None and old.problem is not None:
            print(f"cl gui reset removes nothing here: {_shown(place.path)} {old.problem}.\nIf that is your GUI setup, "
                  "move it away yourself, then type:\n" + command_to_type("gui setup") + "\nNothing was changed.")
            return 1
        if old is None:
            print(f"There is no GUI setup at {_shown(place.path)}: nothing to remove. Setting one up there.")
        else:
            _confirm_reset(old, place)
    except SetupError as ex:
        print(f"The GUI was NOT reset. {ex} Nothing was changed.")
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nThe GUI was NOT reset (interrupted). Nothing was changed.")
        return 1
    from cryptoluggage.tray_service import _Interruptible
    with _environment_of(place), _Interruptible():      # a closed terminal also cleans up (and puts the old one back)
        if not set_up_new(place.path, replacing=old):
            return 1
        _finish(place)
    _print_service_hint()
    return 0
