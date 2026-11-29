# -*- coding: utf-8 -*-
"""Setting up the web UI luggage of `cl gui`, in the terminal only (see doc/gui-design.md).

The web server never creates or replaces that luggage: whoever reaches its port could otherwise set it up and get a
session. Setting it up takes a terminal on this machine, as `cl gui setup`, as the first `cl gui`, or as part of
`cl tray install`.

The luggage is built as a draft in a private directory next to its final place and only then given its name, with a
call that cannot replace anything (see publish_new). So a running `cl gui` never sees a half-made one, a failed set-up
leaves nothing behind, and nothing that exists is ever overwritten or removed.
"""
import os
import shlex
import shutil
import stat
import sys
import tempfile

import cryptoluggage
from cryptoluggage.luggage import (_occupied_for_a_new_file, _rollback_detector_path_for, public_luggage_id,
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
    again = ("the GUI cannot be unlocked: set it up again (\"Reset GUI\" on the unlock page copies the command for "
             "it). Your luggages are not affected.")
    if kind in ("tpm-machine", "tpm-os"):
        lapse = ("If the TPM is reset or the firmware changes" if kind == "tpm-machine"
                 else "If the TPM is reset or the boot chain (bootloader, Secure Boot) changes")
        return ("The GUI will open by itself, unlocked by this machine's TPM.\n" + AUTOMATIC_ACCESS
                + f"\n• {lapse}, {again}")
    who = ("Anyone who can touch the plugged-in key can open the GUI (no PIN)." if kind == "fido2-nopin"
           else "Anyone with the plugged-in key and its PIN can open the GUI.")
    return f"The GUI will be unlocked with this security key.\n• {who}\n• If the key is lost or reset, {again}"


class SetupError(Exception):
    """The GUI luggage was not set up (or did not open); the message says why. Nothing is left behind."""


def is_interactive() -> bool:
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except (AttributeError, ValueError, OSError):
        return False


# --- the commands the user is told to run -------------------------------------------------------------------------

def cl_command() -> list:
    """The command words that run the `cl` in use: the `cl` script this process was started with, else this
    interpreter running the package (-P: without the current directory on the module path)."""
    started = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if os.path.basename(started) == "cl" and os.path.isfile(started) and os.access(started, os.X_OK):
        return [started]
    return [sys.executable, *(["-P"] if sys.version_info >= (3, 11) else []), "-m", "cryptoluggage"]


def _account_home() -> "str | None":
    """The home directory the password database gives this account, whatever HOME says; None when there is none."""
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir
    except (ImportError, AttributeError, KeyError, OSError):
        return None


def shell_word(path: str) -> str:
    """`path` as one quoted shell word. Under the home directory it is written `~/...`, so a command that is shown to
    any local client (the GUI's public gate state) does not carry the user name.

    The shell the command is pasted into expands `~` with ITS HOME, which is normally the account's home directory.
    So `~` is only written when this process's HOME is that very directory; otherwise (a server started with another
    HOME) the path is written in full, or the command could remove and set up another GUI's files."""
    home = os.path.expanduser("~").rstrip(os.sep)
    account = _account_home()
    if home and os.path.isabs(home) and account is not None and home == account.rstrip(os.sep):
        if path == home:
            return "~"
        if path.startswith(home + os.sep):
            return "~/" + shlex.quote(path[len(home) + 1:].lstrip(os.sep))
    return shlex.quote(path)


def _absolute(path: str) -> str:
    # not normalised: ".." after a symbolic link must keep its meaning
    return path if os.path.isabs(path) else os.path.join(os.getcwd(), path)


def _printable(command: str) -> "str | None":
    """None for a command that is not text (it cannot be put in a reply)."""
    try:
        command.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return command


def setup_command(webui_path: str) -> "str | None":
    """The command that sets up the web UI luggage at `webui_path` (<config home>/cryptoluggage/webui.lug). It names the
    configuration home, which the user's shell may not share with the server: the luggage and the machine's local
    records for it (the TPM keyslot's among them) must be where the server looks."""
    config_home = os.path.dirname(os.path.dirname(_absolute(webui_path)))
    program, *rest = cl_command()
    words = [shell_word(program), *(shlex.quote(word) for word in rest), "gui", "setup", "--config-home",
             shell_word(config_home)]
    return _printable(" ".join(words))


def reset_command(webui_path: str) -> "str | None":
    """The one line that removes the web UI luggage at `webui_path` and sets up a new one."""
    setup = setup_command(webui_path)
    return None if setup is None else _printable(f"rm -- {shell_word(_absolute(webui_path))} && {setup}")


# --- creation -----------------------------------------------------------------------------------------------------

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


def _remove_staging(staging: str) -> None:
    """Remove the draft's directory, one of our own made just before; says so when that is not possible."""
    if not os.path.lexists(staging):
        return
    try:
        shutil.rmtree(staging)
    except OSError as ex:
        print(f"Could not remove {staging} ({ex.strerror or ex}): delete it by hand.")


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


def create_gui_luggage(path: str, record=None) -> Created:
    """Ask how the GUI is to be unlocked and make its luggage at `path`, which must be free. Needs a terminal. On any
    failure, a Ctrl+C included, nothing is left behind and nothing that existed is touched.

    :param record: given the Created BEFORE the luggage can be at `path`, so that whoever may still have to undo it
        (a Ctrl+C just as it is published or returned) can: its undo() does nothing to any other file."""
    path = os.path.abspath(path)
    _refuse_occupied(path)
    directory = os.path.dirname(path)
    made, ids, staging, created = [], [], None, None
    try:
        made = _make_directories(directory)
        info = os.stat(directory)
        if info.st_uid != os.getuid():          # its owner could replace the file
            raise SetupError(f"{directory} belongs to another user, so nothing is created there. Check "
                             "XDG_CONFIG_HOME.")
        kind = ask_kind()
        if info.st_mode & 0o077:
            os.chmod(directory, 0o700)
        staging = tempfile.mkdtemp(prefix=".gui-setup-", dir=directory)
        draft = os.path.join(staging, os.path.basename(path))
        old_umask = os.umask(0o077)
        try:
            _make_draft(draft, kind, ids)
        finally:
            os.umask(old_umask)
        os.chmod(draft, 0o600)
        _refuse_occupied(path)
        created = Created(path, ids[-1], made)       # on record before the file can be at `path`
        if record is not None:
            record(created)
        publish_new(draft, path)
        _remove_staging(staging)
    except BaseException:
        if staging is not None:
            _remove_staging(staging)
        kept = None
        if created is not None:
            try:
                created.undo()                      # removes `path` only if it is the luggage made here
            except OSError as ex:
                kept = created.luggage_id           # still there: its local records stay with it
                print(f"Could not remove {path} ({ex.strerror or ex}): delete it by hand.")
        for luggage_id in set(ids) - {kept}:
            _forget_local_state(luggage_id)
        _remove_empty(made)
        raise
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


def set_up_new(path: str) -> bool:
    """create_gui_luggage for the command line: prints the outcome, returns whether the GUI is set up now."""
    records = []
    try:
        create_gui_luggage(path, record=records.append)
    except SetupError as ex:
        print(f"The GUI was NOT set up. {ex}")
        return False
    except (KeyboardInterrupt, EOFError):
        try:
            for created in records:                 # also an interruption on the way out of the creation
                created.undo()
        except OSError as ex:
            print(f"\nInterrupted, and {path} could not be removed ({ex.strerror or ex}): delete it by hand.")
            return False
        print("\nThe GUI was NOT set up (interrupted).")
        return False
    print(f"The GUI is set up: {path}")
    return True


USAGE = "Usage: cl gui setup [--config-home <directory>]"


def main(argv) -> int:
    """`cl gui setup`."""
    config_home = None
    arguments = list(argv)
    while arguments:
        word = arguments.pop(0)
        if word == "--config-home" and arguments:
            config_home = arguments.pop(0)
        elif word.startswith("--config-home="):
            config_home = word.split("=", 1)[1]
        else:
            print(f"Unknown argument {word!r}. {USAGE}")
            return 2
    if config_home is not None:
        if not config_home:
            print(f"--config-home needs a directory. {USAGE}")
            return 2
        # also where this machine's local records about the luggage go, as for the `cl gui` that will use it
        os.environ["XDG_CONFIG_HOME"] = os.path.abspath(os.path.expanduser(config_home))
    from cryptoluggage import web
    path = web.default_webui_path()
    web._migrate_old_name(path)
    if os.path.lexists(path):
        print(f"The GUI is set up already ({path}); it is never overwritten. To set it up anew, remove it and set "
              f"it up in one go:\n  {reset_command(path)}")
        return 1
    if not is_interactive():
        print("cl gui setup asks how the GUI is to be unlocked, so it must be run in a terminal.")
        return 1
    if not set_up_new(path):
        return 1
    print("A running `cl gui` uses it at once: reload its page. Otherwise start `cl gui`.")
    from cryptoluggage import tray_service
    hint = tray_service.restart_hint()
    if hint:
        print(hint)
    return 0
