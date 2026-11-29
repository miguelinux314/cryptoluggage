# -*- coding: utf-8 -*-
"""Which web UI luggage the GUI of this account really uses, put on record at one fixed place per user, so that
`cl gui reset` and `cl gui setup` find it from any directory and any terminal (see doc/gui-design.md).

Where a GUI keeps its luggage follows XDG_CONFIG_HOME and HOME, which the server (a service, say) and the shell the
user types in need not share. So the record's own place follows NEITHER: it is under the home directory that the
password database gives the account.

The record is a hint about where to look, nothing more. Whoever reads it shows the full path to the user, checks the
file there for itself, and removes nothing without the user's typed word.
"""
import collections
import json
import os
import stat
import tempfile

RECORD_NAME = "gui-location.json"
_MAX_BYTES = 64 * 1024

Record = collections.namedtuple("Record", ("webui_path", "anchor_dir", "luggage_id"))
Record.__doc__ = """webui_path: the web UI luggage, <configuration home>/cryptoluggage/webui.lug. anchor_dir: the
CRYPTOLUGGAGE_ANCHOR_DIR of who wrote the record (usually None: the machine's local records about a luggage are then in
the luggage's own directory). luggage_id: that of the file there when it was recorded, None for no file."""


class RecordError(Exception):
    """There is something at the record's place that cannot be used as the record; the message says why."""


def account_home() -> "str | None":
    """The home directory the password database gives this account, whatever HOME says; None when there is none."""
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir
    except (ImportError, AttributeError, KeyError, OSError):
        return None


def record_path() -> "str | None":
    home = account_home()
    if not home or not os.path.isabs(home):
        return None
    return os.path.join(home, ".config", "cryptoluggage", RECORD_NAME)


def _is_plain_absolute_path(path) -> bool:
    # printable: it is shown to the user, who must see what it really says (no terminal control sequences)
    return isinstance(path, str) and os.path.isabs(path) and path.isprintable()


def is_gui_path(path) -> bool:
    """Whether `path` has the form every web UI luggage has: <a directory>/cryptoluggage/webui.lug, absolute."""
    return (_is_plain_absolute_path(path) and os.path.basename(path) == "webui.lug"
            and os.path.basename(os.path.dirname(path)) == "cryptoluggage")


def read() -> "Record | None":
    """The record, or None when there is none. RecordError for anything else at its place, or content it cannot hold."""
    path = record_path()
    if path is None:
        return None
    try:
        there = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as ex:
        raise RecordError(f"{path} cannot be looked at ({ex.strerror or ex})")
    if not stat.S_ISREG(there.st_mode):
        raise RecordError(f"{path} is not a regular file")
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise RecordError(f"{path} is not a regular file")
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise RecordError(f"{path} belongs to another user, or others may write to it")
            data = handle.read(_MAX_BYTES + 1)
    except OSError as ex:
        raise RecordError(f"{path} cannot be read ({ex.strerror or ex})")
    try:
        if len(data) > _MAX_BYTES:
            raise ValueError("too large")
        content = json.loads(data.decode("utf-8"))
        if not isinstance(content, dict) or content.get("version") != 1:
            raise ValueError("not a version 1 record")
        record = Record(content.get("webui_path"), content.get("anchor_dir"), content.get("luggage_id"))
        if not is_gui_path(record.webui_path):
            raise ValueError("what it names is not a <directory>/cryptoluggage/webui.lug")
        if record.anchor_dir is not None and not _is_plain_absolute_path(record.anchor_dir):
            raise ValueError("bad anchor_dir")
        if record.luggage_id is not None and not isinstance(record.luggage_id, str):
            raise ValueError("bad luggage_id")
    except (ValueError, RecursionError) as ex:
        raise RecordError(f"{path} does not hold a usable record ({ex})")
    return record


def write(webui_path: str, anchor_dir: "str | None", luggage_id: "str | None") -> bool:
    """Put on record that the GUI uses `webui_path`. Writes only when the record would change, and atomically (0600).

    :return: False when nothing can be recorded (no account home, or a path that the record cannot hold).
    :raises OSError: when writing fails."""
    path = record_path()
    if anchor_dir is not None and not _is_plain_absolute_path(anchor_dir):
        return False
    if path is None or not is_gui_path(webui_path):
        return False
    record = Record(webui_path, anchor_dir, luggage_id)
    try:
        if read() == record:
            return True
    except RecordError:
        pass                                    # replaced below
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    descriptor, draft = tempfile.mkstemp(prefix=".gui-location-", dir=directory)      # 0600
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, **record._asdict()}, handle, sort_keys=True)
        os.replace(draft, path)                 # our own record: a link planted there is replaced, not followed
    finally:
        if os.path.lexists(draft):
            os.remove(draft)
    return True
