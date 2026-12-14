#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cryptoluggage's entry point
"""

import argparse
import collections
import contextlib
import csv
import math
import datetime
import fnmatch
import getpass
import hashlib
import inspect
import json
import os
import platform
import platformdirs
import glob
import posixpath
import prompt_toolkit
import prompt_toolkit.auto_suggest
import prompt_toolkit.completion
import prompt_toolkit.document
import prompt_toolkit.filters
import prompt_toolkit.key_binding
import prompt_toolkit.lexers
from prompt_toolkit import print_formatted_text as _prompt_toolkit_print
from prompt_toolkit.completion import WordCompleter
from prompt_toolkit.shortcuts import CompleteStyle
import qrcode
import re
import secrets
import shlex
import shutil
import socket
import stat
import string
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import traceback
import urllib.error
import urllib.request
import warnings

from packaging.version import InvalidVersion
from packaging.version import parse as parse_version

import cryptography
import cryptoluggage
from cryptoluggage import boot_media
from cryptoluggage import hostos
from cryptoluggage import autofire
from cryptoluggage import model
from cryptoluggage import cli_groups
from cryptoluggage.luggage import (BadPathException, OverwriteRefuseError,
                                   InvalidLuggageParamsError, LuggageParams,
                                   KeyslotError, PassphraseFactor, NotRegularFileError, public_luggage_id,
                                   _witness_new_luggage_ids, SideFilesNotRestoredError)
# fido2_keyslot.py never imports the `fido2` package at module level (see its own
# docstring), so importing these names costs nothing on a path that never touches FIDO2 -
# only actually calling into a Fido2Factor does.
from cryptoluggage.fido2_keyslot import (
    Fido2Factor, Fido2Interaction, Fido2NotAvailableError,
    DEFAULT_ENROLL_TIMEOUT_MS, uv_capability_message)


def parse_bool_flag(value) -> bool:
    """Interpret a CLI-provided value as a boolean flag (e.g. for a force/overwrite option)."""
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "y", "force", "--force")


# An import is announced only when it is big enough for its memory use to matter: peak RAM is about 4x the largest
# file (see _announce_import), so this is a peak of about 64 MiB. Below it the notice is just noise.
_IMPORT_ANNOUNCE_MIN_LARGEST_FILE = 16 * 1024 * 1024


def _announce_import(disk_path: str) -> None:
    """Say, before a LARGE import starts (largest file at least _IMPORT_ANNOUNCE_MIN_LARGEST_FILE; nothing at
    all for small ones), how much work it is: the number and total size of the
    files, the largest one (each file is read into memory whole, peak RAM about 4x its size and
    the stored copy is about 1.25x as large - measured), and that Ctrl+C cancels only this
    import."""
    if os.path.isdir(disk_path):
        sizes = []
        for dirpath, _dirs, names in os.walk(disk_path, followlinks=True):
            for name in names:
                try:
                    sizes.append(os.path.getsize(os.path.join(dirpath, name)))
                except OSError:
                    pass
        what = (f"{len(sizes)} file(s), {_format_size_human(sum(sizes))} in total")
        largest = max(sizes, default=0)
    else:
        try:
            largest = os.path.getsize(disk_path)
        except OSError:
            return
        what = _format_size_human(largest)
    if largest < _IMPORT_ANNOUNCE_MIN_LARGEST_FILE:
        return
    print(f"Importing {disk_path!r}: {what}. Each file is read into memory whole (peak RAM about "
          f"{_format_size_human(4 * largest)} for the largest one) and stored encrypted "
          f"(about {_format_size_human(int(1.25 * largest))} in the luggage). "
          f"Ctrl+C cancels this import only and leaves the luggage unchanged.")


def _format_size_human(num_bytes: int) -> str:
    """Return a human-readable size string like '12.0 KiB' for num_bytes (binary/IEC units).
    """
    size = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if size < 1024 or unit == "PiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


# PyPI JSON API lookup timeout for cl info's automatic version check - short, since even
# though it's on by default (cached, see _fetch_latest_pypi_version - typically a fast local
# lookup, not a real network call), it should never make cl info hang or feel slow on a
# cache-miss day. Any failure (offline, timeout, PyPI down, unexpected response shape)
# degrades to "unknown", never an error.
_PYPI_VERSION_CHECK_TIMEOUT_SECONDS = 2.0


def _pypi_cache_dir() -> str:
    """Per-user cache directory for cl info's automatic PyPI version lookups -
    CRYPTOLUGGAGE_CACHE_DIR
    overrides it (test isolation, same pattern as luggage.py's CRYPTOLUGGAGE_ANCHOR_DIR for
    the rollback-detector/signing-nonce local state), else platformdirs' own per-user cache
    directory (e.g. ~/.cache/cryptoluggage on Linux) - this is disposable, re-derivable data,
    not configuration or durable state, so it deliberately doesn't share a directory with
    either of those."""
    path = os.environ.get("CRYPTOLUGGAGE_CACHE_DIR") or platformdirs.user_cache_dir(
        "cryptoluggage", appauthor=False)
    os.makedirs(path, exist_ok=True)
    return path


def _pypi_cache_path() -> str:
    return os.path.join(_pypi_cache_dir(), "pypi-versions.json")


def _read_pypi_cache() -> dict:
    try:
        with open(_pypi_cache_path(), "r") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _write_pypi_cache_atomic(cache: dict) -> None:
    # Best-effort: a failed cache write must never break cl info itself, just cost the next
    # call a network round trip it could have skipped.
    try:
        cache_dir = _pypi_cache_dir()
        fd, tmp_path = tempfile.mkstemp(dir=cache_dir, prefix=".pypi-versions-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(cache, f)
            os.replace(tmp_path, _pypi_cache_path())
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
    except OSError:
        pass


def _fetch_latest_pypi_version(package_name: str, allow_network: bool = True) -> str:
    """Best-effort lookup of package_name's latest released version on PyPI, cached for the
    rest of the calendar day (see _pypi_cache_dir) - repeated calls the same day (cl info
    checks by default, every time, unless -q/--quiet is passed) reuse the cached value
    instead of re-hitting the network every time. Returns None on ANY failure (offline,
    timeout, non-200, unexpected JSON shape) - never raises, since this is only ever used for
    a purely informational display, not anything cl info's correctness depends on. A failed
    lookup is never cached, so the very next call (even later the same day) retries the
    network rather than staying "unknown" until tomorrow.

    :param allow_network: False answers from today's cache only (None on a miss), never
      touching the network - used to avoid paying a second timeout right after a first
      lookup already failed (offline)."""
    today = datetime.date.today().isoformat()
    cache = _read_pypi_cache()
    cached = cache.get(package_name)
    if isinstance(cached, dict) and cached.get("date") == today and cached.get("version"):
        return cached["version"]
    if not allow_network:
        return None
    try:
        with urllib.request.urlopen(
                f"https://pypi.org/pypi/{package_name}/json",
                timeout=_PYPI_VERSION_CHECK_TIMEOUT_SECONDS) as response:
            data = json.loads(response.read().decode("utf-8"))
        version = data["info"]["version"]
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, TypeError):
        return None
    cache[package_name] = {"version": version, "date": today}
    _write_pypi_cache_atomic(cache)
    return version


def _system_info_rows(check_updates: bool = False) -> list:
    """Rows describing the currently-running environment, not any particular Luggage file -
    shown in its own section, separate from (and never mixed into) a Luggage's own info or
    its --json output.

    :param check_updates: if True, also query PyPI (network access - see
      _fetch_latest_pypi_version) for the latest released cryptoluggage/cryptography
      versions and color each row OK (green, up to date), WARN (amber, a newer release
      exists), or "dev" (magenta, installed is numerically AHEAD of the latest published
      release - a dev/pre-release build, not something to warn about but worth signaling
      distinctly from exactly-latest) - or leave it unstyled if the lookup failed (e.g.
      offline). False (the default) never touches the network - cl info otherwise never
      does either.
    """
    rows = [("Hostname", socket.gethostname()),
            ("Python version", platform.python_version())]
    network_failed = False
    for label, installed, package_name in (
            ("cryptoluggage version", cryptoluggage.__version__, "cryptoluggage"),
            ("cryptography version", cryptography.__version__, "cryptography")):
        if not check_updates:
            rows.append((label, installed))
            continue
        # After one failed lookup (offline/PyPI down) the next package is answered from the
        # cache only, so being offline costs one timeout, not one per package.
        latest = _fetch_latest_pypi_version(package_name, allow_network=not network_failed)
        if latest is None:
            network_failed = True
            rows.append((label, f"{installed} (latest: unknown - offline?)"))
            continue
        if installed == latest:
            rows.append((label, f"{installed} (latest)", _BOX_OK_STYLE))
            continue
        try:
            # PEP 440-aware comparison, not a string one: a dev/pre-release version (e.g.
            # "4.0.0.dev0") can be numerically AHEAD of the latest published release (e.g.
            # "3.1.4") without that being anything to warn about - shown as its own distinct
            # "dev" state (magenta) rather than either WARN (genuinely older) or OK
            # (indistinguishable from exactly-latest).
            installed_parsed, latest_parsed = parse_version(installed), parse_version(latest)
        except InvalidVersion:
            rows.append((label, f"{installed} (latest: {latest})"))
            continue
        if installed_parsed < latest_parsed:
            style = _BOX_WARN_STYLE
        elif installed_parsed > latest_parsed:
            style = _BOX_DEV_STYLE
        else:
            style = _BOX_OK_STYLE
        rows.append((label, f"{installed} (latest: {latest})", style))
    try:
        from cryptoluggage.fido2_keyslot import _require_fido2
        _require_fido2()
    except Fido2NotAvailableError as ex:
        # fido2 is a plain (non-optional) dependency since cryptoluggage >= 4.0.0, so this
        # is rare - a broken venv, an offline install, or a manually removed package - but
        # worth a clear line here rather than a raw ImportError the first time a FIDO2
        # command actually needs it.
        rows.append(("FIDO2 key support", f"not available ({ex})", _BOX_WARN_STYLE))
    else:
        rows.append(("FIDO2 key support", "available", _BOX_OK_STYLE))
    # TPM support: which access route is currently available, WITHOUT actually touching the
    # TPM (no hello()/subprocess/RPC here - just "is there a route at all"), so `cl info` stays
    # fast and side-effect-free by default, matching every other System info row.
    from cryptoluggage.tpm_keyslot import select_backend, DaemonBackend
    backend = select_backend()
    if backend is None and hostos.is_windows():
        rows.append(("TPM support", "not available on Windows"))
    elif backend is None:
        rows.append(("TPM support", "unavailable (see `cl tpm info`)"))
    elif isinstance(backend, DaemonBackend):
        rows.append(("TPM support", "available (cryptoluggage-tpmd)", _BOX_OK_STYLE))
    else:
        rows.append(("TPM support", "available (direct device access)", _BOX_OK_STYLE))
    return rows


# The project's established orange accent (see the animated "◐ Luggage ◑" prompt in
# __main__(), which uses this exact color for its cursor) - used for the box's border and
# every section title, so `cl info`'s output reads as part of the same tool. Muted gray for
# labels, plain/bold for values by default; OK (green)/WARN (amber) override a row's value
# style specifically to flag it as up to date vs. worth upgrading (library versions, luggage
# format version, KDF choice - see _system_info_rows/print_luggage_info). prompt_toolkit
# itself decides whether the terminal actually supports these colors (and cleanly renders
# plain, uncolored text - confirmed via manual testing - when output isn't a real terminal,
# e.g. piped or redirected), so this never breaks scripting/piping cl info's output.
# Help cards: the 1st, 2nd and 3rd mandatory argument of a command get a pale purple, green and
# blue (in the syntax line and in the argument list); options are set a little dimmer.
_ARG_STYLES = ("#8970ac", "#00ff77", "#00b3ff")      # purple, green and blue, as the owner chose
_COMMAND_NAME_STYLE = "#C4884A bold"     # the command's own name in a syntax line: the same pale orange as the labels
_OPTION_LABEL_STYLE = "#b59a7d"
_OPTION_STYLE = _OPTION_LABEL_STYLE       # the same dimmer colour in the syntax line and in the list
_BOX_ACCENT_STYLE = "#ff5500 bold"
_BOX_LABEL_STYLE = "#aaaaaa bold"
# Same gray as _BOX_LABEL_STYLE, not bold - for the part of a label that is context rather than
# the command/subcommand word itself (the "cl <group> " prefix and any trailing arguments/
# options), so the one word that answers "what do I type" is what stands out - see
# _group_section.
_BOX_LABEL_PLAIN_STYLE = "#aaaaaa"
_BOX_VALUE_STYLE = ""
# Bold, same color as _BOX_VALUE_STYLE - used for the "<command>"/"<subcommand>" placeholder at
# the end of a "Syntax: ..." title, so it reads as the one piece of that line you fill in.
_BOX_VALUE_BOLD_STYLE = "bold"
_BOX_OK_STYLE = "#33cc66 bold"
_BOX_WARN_STYLE = "#ffcc00 bold"
# A genuinely detected rollback (Rollback check: "invalid") is a stronger signal than the
# amber WARN rows above (a nudge, e.g. "not on the best kdf yet") - its own red, so it never
# reads as just another nudge.
_BOX_ERROR_STYLE = "#ff3333 bold"
# A dev/pre-release install running numerically AHEAD of the latest published release (e.g.
# "4.0.0.dev0" vs. a published "3.1.4") isn't "outdated" (WARN) or indistinguishable from
# exactly-latest (OK) - it's its own third state worth signaling at a glance. Same muted
# saturation as the rest of the palette, not neon.
_BOX_DEV_STYLE = "#cc66cc bold"
# Purely informational, not a judgment either way (unlike OK/WARN/ERROR) - a nudge that more
# information is available on request, e.g. Rollback check's unverified "present".
_BOX_INFO_STYLE = "#3399ff bold"

# The compact "CRYPTOLUGGAGE" wordmark, copied verbatim from logos.txt's own lines 94-99 (kept
# as a literal here rather than read from that file at runtime, since logos.txt lives at the
# repo root, outside the installed package). Shown in the project's orange accent ahead of the
# CLI's top-level welcome screen and `cl help` - see _print_logo.
_LOGO_LINES = (
    r"  ┌┬──┐ ┌┬──┐ ┌┐ ┌┐ ┌┬──┐ ┌─┬┬─┐ ┌┬──┐",
    r"  ├┤    ├┼─┬┘ └┴─┼┤ ├┼──┘   ├┤   ├┤  │",
    r"  └┴──┘ └┘ └  └──┴┘ └┘      └┘   └┴──┘",
    r"┌┐    ┌┐  ┐ ┌┬──  ┌┬──  ┌┬──┐ ┌┬──  ┌┬──┐",
    r"├┤    ├┤  │ ├┤ ┬┐ ├┤ ┬┐ ├┼──┤ ├┤ ┬┐ ├┼─",
    r"└┴──┘ └┴──┘ └┴─┴┘ └┴─┴┘ └┘  ┘ └┴─┴┘ └┴──┘",
)

# The padlock art above the wordmark (logos.txt lines 102-121: locked; 124-143: open - same
# copied-verbatim-as-a-literal reasoning as _LOGO_LINES). _print_logo() puts the locked one on
# top by default, one blank row above the wordmark; the open one is available for a context
# where the Luggage is already known to be unlocked.
_LOGO_PADLOCK_LOCKED = (
    '               ;▄▄▄▄▄▄▄',
    '           ,▄#▀└-     └*▀▄⌂',
    '          ▄█└:,═^`  `"─,.,▀█,',
    '         █▀╓≥^          `╦r╙█∩',
    '        ▐█ ▓⌂             ╫w║█',
    '        █▌▐▌              ▐▌▐█',
    '        █▌▐▌              ▐▌▐█',
    '        █▌▐▌              ▐▌▐█',
    '        █▌▐▌              ▐▌▐█',
    '     ]░╣ßM╣▓M╬╬╬╬å╫╣╣╬╬╬R╬▓╣╣╣▓Ω╬',
    '     Ü░▓MU╜%│^└└]░Γ╘Ö░░░u≥╙▀┬▀▓h╫',
    '     ]░▓░÷]╟¿»╔╦╚H░╦╪H╦┌┴╓,░*q▓U╫',
    '     ]j▓my]⌂A╝░⌂r\'\'\'.j²"]╩!näí▓Uj',
    '     ]j▓M░╠░┬╫░░░∞``.┘»!9¼%Hr]▓U]',
    '     ]░▓U\\╓∞─╫░*░░,."t^ïS┴░░╘]▓░]',
    '     ]░▓╚╪╙░y╫░ - `"░≡r*╨⌂²Duì▓░r',
    "     ] ║M░░:)r``╔,»,┐H~ `,`H']⌡-|",
    '       ╟M*"^»═«░]*ⁿh╘U^*º«,⌐|"╬░:',
    '     r]╢wµµ╔≤≥rrµwµΩ╔╔mæ≤≤╗≥≥w╬░╔',
    '     ª╨≡╨dσh*τ*j▓ÑDD╬█M*h*hdd╨╨K╩',
)
_LOGO_PADLOCK_OPEN = (
    '               ;▄▄▄▄▄▄▄',
    '           ,▄#▀└-     └*▀▄⌂',
    '          ▄█└:,═^`  `"─,.,▀█,',
    '         █▀╓≥^          `╦r╙█∩',
    '        ▐█ ▓⌂             ╫w║█',
    '                          ▐▌▐█',
    '                          ▐▌▐█',
    '                          ▐▌▐█',
    '                          ▐▌▐█',
    '     ]░╣ßM╣▓M╬╬╬╬å╫╣╣╬╬╬R╬▓╣╣╣▓Ω╬',
    '     Ü░▓MU╜%│^└└]░Γ╘Ö░░░u≥╙▀┬▀▓h╫',
    '     ]░▓░÷]╟¿»╔╦╚H░╦╪H╦┌┴╓,░*q▓U╫',
    '     ]j▓my]⌂A╝░⌂r\'\'\'.j²"]╩!näí▓Uj',
    '     ]j▓M░╠░┬╫░░░∞``.┘»!9¼%Hr]▓U]',
    '     ]░▓U\\╓∞─╫░*░░,."t^ïS┴░░╘]▓░]',
    '     ]░▓╚╪╙░y╫░ - `"░≡r*╨⌂²Duì▓░r',
    "     ] ║M░░:)r``╔,»,┐H~ `,`H']⌡-|",
    '       ╟M*"^»═«░]*ⁿh╘U^*º«,⌐|"╬░:',
    '     r]╢wµµ╔≤≥rrµwµΩ╔╔mæ≤≤╗≥≥w╬░╔',
    '     ª╨≡╨dσh*τ*j▓ÑDD╬█M*h*hdd╨╨K╩',
)


def _print_logo(open: bool = False, padlock: bool = True, width: int = None) -> None:
    """Print _LOGO_LINES (the CRYPTO/LUGGAGE wordmark), one blank row, then the padlock (locked by
    default; the open one when open=True, for a context where the Luggage is already known to be
    unlocked) - all in the orange accent, unconditionally (prompt_toolkit itself falls back to plain text when the
    terminal can't show color). padlock=False prints the wordmark alone (the help screens)."""
    # NB: `open` here is this flag; the builtin open() is not used in this function.
    # print_formatted_text always ends its own output with a newline (like print()), so the
    # LAST line must not carry one of its own too - joined with "\n" between lines only, same
    # as _print_box's own last fragment ("...╯", no trailing "\n").
    art = _LOGO_PADLOCK_OPEN if open else _LOGO_PADLOCK_LOCKED
    encoding = getattr(sys.stdout, "encoding", None)
    if padlock and not hostos.can_encode(hostos.fit_borders("".join(art), encoding), encoding):
        padlock = False             # most of its strokes would come out as "?": the wordmark alone
    lines = [*_LOGO_LINES, "", *art] if padlock else [*_LOGO_LINES]
    if width is not None:
        # Centred over `width` columns (the box that follows it).
        pad = max(0, (width - max(len(line) for line in lines)) // 2)
        lines = [" " * pad + line if line else line for line in lines]
    fragments = [(_BOX_ACCENT_STYLE, "\n".join(lines))]
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=sys.stdout)


# Set by a help screen that wants something printed right above its box, centred on the box's
# width: _print_box calls it once with that width (the full line, borders included) just before
# drawing, then clears it.
_BOX_PRELUDE = None

# When a list, _print_box appends each box's fragments to it instead of printing (see
# _print_info_boxes, which lays the info boxes out next to the logo when the terminal is wide).
_BOX_CAPTURE = None


def _row_value_length(value) -> int:
    """Plain character length of a row's label or value, whether it's a plain string or a list
    of (style, text) fragments (prompt_toolkit's own convention) for mixed-style rendering
    within one row - see _print_box."""
    if isinstance(value, list):
        return sum(len(text) for _, text in value)
    return len(value)


def _row_plain_text(value) -> str:
    """A row's label or value as plain text, styling dropped - used only to re-wrap a cell
    that's too wide to fit (see _print_box's width cap): wrapping loses any partial-bold
    styling for that one cell, which is an acceptable trade against actually overflowing the
    screen."""
    if isinstance(value, list):
        return "".join(text for _, text in value)
    return value


# A row that is just a blank line inside a box's body - not a section break (see _print_box's
# own blank row between sections), but a visual separator WITHIN one section's rows, e.g.
# _print_command_help_box's Summary / Usage / per-argument groups. Distinguished from an
# ordinary ("", value) continuation row (used when a wrapped value spans multiple lines) by
# label being None, not "".
_BOX_BLANK_ROW = (None, None)


class _BoxText(str):
    """A row's text shown as a plain line - regular colour, flush left, no "label : value"
    alignment - see _box_text_row."""


def _box_text_row(text: str) -> tuple:
    """A regular line inside a section's rows (e.g. a command card's summary): not aligned to
    the ":" column, wrapped to the box width."""
    return (None, _BoxText(text))


def _box_header_row(text: str) -> tuple:
    """A header row inside a section's rows: `text` flush left in the accent
    colour, introducing the rows that follow it. Like the blank
    row its label is None (so widths and wrapping ignore it); the text rides in the value."""
    return (None, text)


def _wrap_syntax(text: str, width: int) -> list:
    """A command line cut into lines of at most width characters, breaking only between words
    and, when every [...] / (...) group still fits a line, never inside one."""
    protected = re.sub(r"[\[(][^\[\]()]*[\])]", lambda m: m.group(0).replace(" ", "\x00"), text)
    lines = textwrap.wrap(protected, width=max(1, width), break_on_hyphens=False,
                          break_long_words=False)
    if any(len(line) > width for line in lines):
        lines = textwrap.wrap(text, width=max(1, width), break_on_hyphens=False)
    return [line.replace("\x00", " ") for line in lines] or [""]


def _box_widths(sections: list) -> tuple:
    """(label_width, content_width) computed across every row of `sections`. Factored out of
    _print_box so several separately-printed boxes (one per section - see print_luggage_info)
    can still share one column alignment, exactly as if they were one combined box.

    A section is (title, rows) or (title, rows, subheader) - see _print_box."""
    all_rows = [row for section in sections for row in section[1] if row[0] is not None]
    label_width = max((_row_value_length(row[0]) for row in all_rows), default=0)
    value_width = max((_row_value_length(row[1]) for row in all_rows), default=0)
    text_width = max((len(row[1]) for section in sections for row in section[1]
                      if row[0] is None and isinstance(row[1], _BoxText)), default=0)
    content_width = max([len(section[0]) for section in sections]
                        + [label_width + 3 + value_width, text_width])
    return label_width, content_width


def _wrap_box_row(row: tuple, label_width: int, value_width: int) -> list:
    """Re-wrap one row's label and/or value onto continuation lines when either no longer fits
    the given widths (see _print_box's width cap) - each cell wraps independently (textwrap,
    plain text; a list-of-fragments cell that needs wrapping falls back to plain text first,
    losing its partial styling for that one cell - an acceptable trade against overflowing the
    screen). A cell that already fits is left exactly as given (so a list-of-fragments label
    that fits keeps its styling). Rows that are already a single line on both sides, and the
    blank-separator sentinel (_BOX_BLANK_ROW), are returned unchanged."""
    if row[0] is None:
        return [row]
    label, value = row[0], row[1]
    tail = row[2:]
    # break_on_hyphens=False: a command line/flag like "--prev-signature" is one token, never a
    # place to wrap - textwrap's default would otherwise cut it to "--prev-" / "signature]".
    label_lines = ([label] if _row_value_length(label) <= label_width
                  else textwrap.wrap(_row_plain_text(label), width=label_width,
                                     break_on_hyphens=False) or [""])
    value_lines = ([value] if _row_value_length(value) <= value_width
                  else textwrap.wrap(_row_plain_text(value), width=value_width,
                                     break_on_hyphens=False) or [""])
    if len(label_lines) == 1 and len(value_lines) == 1:
        return [row]
    line_count = max(len(label_lines), len(value_lines))
    return [(label_lines[i] if i < len(label_lines) else "",
            value_lines[i] if i < len(value_lines) else "", *tail) for i in range(line_count)]


def _mandatory_styles(usage: str) -> dict:
    """{"<name>": style} for the first mandatory arguments (outside any [...] group) of a usage
    or "Syntax: ..." line: their colours in _ARG_STYLES, in order. Used for both the syntax line
    of a command card and the argument list under it."""
    outside = re.sub(r"\[[^\[\]]*\]", "", usage)
    names = []
    for name in re.findall(r"<[^<>\s]+>", outside):
        if name not in names:
            names.append(name)
    return dict(zip(names, _ARG_STYLES))


def _shown(text):
    """A help text as the user sees it: the parameter `luggage_path` is shown as `luggage`."""
    if isinstance(text, str):
        return text.replace("luggage_path", "luggage")
    if isinstance(text, list):
        return [(style, fragment.replace("luggage_path", "luggage")) for style, fragment in text]
    return text


def _shown_sections(sections: list) -> list:
    return [(_shown(section[0]),
             [row if row[0] is None and not isinstance(row[1], str) else
              (None, type(row[1])(_shown(row[1]))) if row[0] is None else      # a header or text row
              (_shown(row[0]), _shown(row[1]), *row[2:]) for row in section[1]],
             *section[2:]) for section in sections]



def print_formatted_text(*args, **kwargs):
    """prompt_toolkit's print_formatted_text, except where there is no console to colour: on Windows, with the output
    redirected (a pipe, a file, a CI log), prompt_toolkit raises NoConsoleScreenBufferError. Then the same text is printed
    without colours instead of crashing."""
    target = kwargs.get("file") or sys.stdout
    if not hostos.shows_borders(target):
        # prompt_toolkit encodes by itself, with "?" for what it cannot, so the borders are replaced before it sees them
        args = tuple(prompt_toolkit.formatted_text.FormattedText(
            (style, hostos.fit_borders(text, target.encoding), *rest)
            for style, text, *rest in prompt_toolkit.formatted_text.to_formatted_text(arg, auto_convert=True))
            for arg in args)
    try:
        return _prompt_toolkit_print(*args, **kwargs)
    except Exception as ex:
        if type(ex).__name__ != "NoConsoleScreenBufferError":
            raise
        text = prompt_toolkit.formatted_text.to_plain_text(prompt_toolkit.formatted_text.to_formatted_text(args[0])) if args else ""
        print(text, file=kwargs.get("file") or sys.stdout)

def _print_box(sections: list, widths: tuple = None, label_style: str = None) -> None:
    """Print sections (a list of (title, rows) tuples) as a single sober, styled box - real
    Unicode box-drawing characters (rounded corners) and the project's orange accent via
    prompt_toolkit, rather than a plain ASCII +/- box. Each row is (label, value) or
    (label, value, value_style) to override _BOX_VALUE_STYLE for the whole value (e.g. OK/WARN
    coloring); value itself may instead be a list of (style, text) fragments (prompt_toolkit's
    own convention; row[2], if given, is then ignored) when only PART of the value needs its
    own color, e.g. Rollback check's "unverified (run --check)" - just "unverified" styled,
    the rest left at _BOX_VALUE_STYLE. Multiple sections share
    one box, each with its own centered title, separated from each other by one blank line
    inside the box; labels are right-aligned so every row's ":" lines up; there is no line
    separating a section's title from its rows.

    :param widths: optional (label_width, content_width) pair, typically from _box_widths()
      computed over a larger set of sections than just these - lets this box's columns line
      up with another box printed separately. Computed from just `sections` if omitted.
    :param label_style: style of the label column (the "x" of every "x : y" row); the help
      screens pass _KEY_STYLE. Default _BOX_LABEL_STYLE (grey), as in cl info.
    """
    label_style = label_style or _BOX_LABEL_STYLE
    sections = _shown_sections(sections)
    label_width, content_width = widths if widths is not None else _box_widths(sections)
    value_width = content_width - label_width - 3
    # Never show a box wider than the terminal (a fixed percentage of the screen - 100% for
    # now, i.e. right up to the edge) - a row whose label and/or value no longer fit the
    # shrunk columns is re-wrapped onto continuation lines (label and value wrap
    # independently; whichever needs fewer lines pads the rest of its cell blank), the same
    # technique _print_command_help_box already used for just its value column. The split
    # between label_width/value_width is kept proportional to their natural sizes so neither
    # column collapses to near-nothing just because the other one is long.
    max_content_width = max(20, shutil.get_terminal_size().columns - 4)
    if content_width > max_content_width:
        available = max(2, max_content_width - 3)
        value_floor = 15
        if label_width + value_floor > available:
            # The label column itself is the (or a) problem - e.g. _group_section's full,
            # single-line command lines. Only then is it worth shrinking: split the
            # available width between both columns, proportional to their natural sizes (so
            # neither collapses to nothing just because the other is long), floored at 10
            # columns each. Otherwise (the common case: a handful of long VALUES next to
            # ordinary short labels, e.g. cl info's "cryptoluggage version"/SHA-256 rows)
            # the label column is left at its natural width, untouched.
            natural_total = label_width + value_width
            if natural_total > 0:
                label_width = round(available * label_width / natural_total)
            label_width = max(10, min(label_width, available - 10))
        value_width = max(1, available - label_width)
        content_width = max_content_width

        def _rewrap(section):
            rows = [r for row in section[1] for r in _wrap_box_row(row, label_width, value_width)]
            return (section[0], rows, *section[2:])
        sections = [_rewrap(section) for section in sections]
    # Center titles on the ":" column (label_width + 1 within content), not on the whole
    # line - the ":" is what visually anchors every row, so that's where a title centered
    # "on the table" should sit too. Clamped so a long title (or one near an edge) never
    # pads negative or overflows content_width.
    colon_index = label_width + 1

    def _title_padding(title):
        left_pad = colon_index - len(title) // 2
        left_pad = max(0, min(left_pad, content_width - len(title)))
        return left_pad, content_width - len(title) - left_pad

    # A "Syntax: ..." title (see _print_cli_welcome/_print_overview/_group_section) gets
    # special treatment here, applied uniformly wherever it's used rather than at each call
    # site: only the word "Syntax:" itself stays in the accent color, the actual syntax reads
    # in the plain value style (it's content, not decoration) - and an accent-colored
    # sub-header (right-aligned to the same colon column the rows line up on, one blank row
    # above it, none below) follows right after, inside the box, ahead of the rows it
    # introduces. "Commands:" by default; a section may be a 3-tuple (title, rows, subheader)
    # to say "Subcommands:" or similar instead. A trailing "<command>"/"<subcommand>"
    # placeholder - the one word that answers "what do I type" - is set bold, same as the
    # actual command/subcommand word in the rows below it (see _group_section).
    _SYNTAX_PREFIX = "Syntax: "
    _PLACEHOLDER_TAIL = re.compile(r"^(.*\s)?(<[^<>\s]+>)$")
    _BLANK_ROW = (_BOX_ACCENT_STYLE, "│ " + " " * content_width + " │\n")

    global _BOX_PRELUDE
    if _BOX_PRELUDE is not None and _BOX_CAPTURE is None:
        prelude, _BOX_PRELUDE = _BOX_PRELUDE, None
        prelude(content_width + 4)
    fragments = [(_BOX_ACCENT_STYLE, "╭" + "─" * (content_width + 2) + "╮\n")]
    for section_index, section in enumerate(sections):
        title, rows = section[0], section[1]
        subheader = section[2] if len(section) > 2 else "Commands:"
        if section_index > 0:
            fragments.append(_BLANK_ROW)
        if title.startswith(_SYNTAX_PREFIX):
            # A syntax too long for one line (a command card's full command line) wraps onto
            # lines indented under the syntax itself, never inside a [...] group if avoidable.
            rest = title[len(_SYNTAX_PREFIX):]
            syntax_lines = _wrap_syntax(rest, content_width - len(_SYNTAX_PREFIX))
            if len(syntax_lines) == 1:
                left_pad, _ = _title_padding(title)
            else:
                left_pad = 0
            for line_index, line in enumerate(syntax_lines):
                fragments.append((_BOX_ACCENT_STYLE, "│ "))
                lead = "Syntax: " if line_index == 0 else " " * len(_SYNTAX_PREFIX)
                fragments.append((_BOX_ACCENT_STYLE, " " * left_pad + lead))
                # The trailing "<command>"/"<subcommand>" placeholder of a screen that lists
                # commands is set bold; a command card's own syntax is shown as it is.
                placeholder_match = (_PLACEHOLDER_TAIL.match(line)
                                     if subheader is not None and line_index == len(syntax_lines) - 1
                                     else None)
                head = placeholder_match.group(1) or "" if placeholder_match else line
                placeholder = placeholder_match.group(2) if placeholder_match else ""
                if line_index == 0:
                    # The command's own name (`create`, `secret set`): the plain words before the
                    # first argument, leaving a leading `cl` as it is.
                    name_match = re.match(r"^(cl )?((?:[\w-]+ )*[\w-]+)(?= |$)(?=(?: [<\[]|$))", head)
                    if name_match and not head.startswith("<"):
                        fragments.append((_BOX_VALUE_STYLE, name_match.group(1) or ""))
                        fragments.append((_COMMAND_NAME_STYLE, name_match.group(2)))
                        head = head[name_match.end():]
                if subheader is None:
                    # A command card's own syntax: mandatory arguments in their colours, the
                    # optional [...] groups dimmed.
                    for piece in re.split(r"(\[[^\[\]]*\]|<[^<>\s]+>)", head):
                        if piece.startswith("["):
                            fragments.append((_OPTION_STYLE, piece))
                        elif piece.startswith("<"):
                            fragments.append((_mandatory_styles(title).get(piece, _BOX_VALUE_STYLE),
                                              piece))
                        else:
                            fragments.append((_BOX_VALUE_STYLE, piece))
                else:
                    fragments.append((_BOX_VALUE_STYLE, head))
                if placeholder:
                    fragments.append((_BOX_VALUE_BOLD_STYLE, placeholder))
                used = left_pad + len(_SYNTAX_PREFIX) + len(line)
                fragments.append((_BOX_VALUE_STYLE, " " * max(0, content_width - used)))
                fragments.append((_BOX_ACCENT_STYLE, " │\n"))
        else:
            left_pad, right_pad = _title_padding(title)
            fragments.append((_BOX_ACCENT_STYLE, "│ "))
            fragments.append((_BOX_ACCENT_STYLE, " " * left_pad + title + " " * right_pad))
            fragments.append((_BOX_ACCENT_STYLE, " │\n"))
        if title.startswith(_SYNTAX_PREFIX):
            fragments.append(_BLANK_ROW)
            if subheader:
                fragments.append((_BOX_ACCENT_STYLE, "│ "))
                # Right-aligned to the same colon column every row's label lines up on, so
                # it reads as part of the same table rather than a stray flush-left line.
                fragments.append((_BOX_ACCENT_STYLE,
                                 subheader.rjust(colon_index).ljust(content_width)))
                fragments.append((_BOX_ACCENT_STYLE, " │\n"))
        for row in rows:
            if row[0] is None:
                if isinstance(row[1], _BoxText):
                    for line in textwrap.wrap(str(row[1]), width=content_width) or [""]:
                        fragments.append((_BOX_ACCENT_STYLE, "│ "))
                        fragments.append((_BOX_VALUE_STYLE, line.ljust(content_width)))
                        fragments.append((_BOX_ACCENT_STYLE, " │\n"))
                elif row[1]:    # a header row (_box_header_row), not a blank one
                    fragments.append((_BOX_ACCENT_STYLE, "│ "))
                    fragments.append((_BOX_ACCENT_STYLE, row[1].ljust(content_width)))
                    fragments.append((_BOX_ACCENT_STYLE, " │\n"))
                else:
                    fragments.append(_BLANK_ROW)
                continue
            label, value = row[0], row[1]
            if not _row_value_length(label) and not _row_value_length(value):
                fragments.append(_BLANK_ROW)       # an empty row is a blank line, with no ":"
                continue
            fragments.append((_BOX_ACCENT_STYLE, "│ "))
            if isinstance(label, list):
                fragments.append((label_style,
                                 " " * max(0, label_width - _row_value_length(label))))
                fragments.extend((label_style if style == _BOX_LABEL_STYLE else style, text)
                                 for style, text in label)
            else:
                fragments.append((label_style, label.rjust(label_width)))
            fragments.append((_BOX_ACCENT_STYLE, " : "))
            if isinstance(value, list):
                fragments.extend(value)
                fragments.append((_BOX_VALUE_STYLE,
                                 " " * (value_width - _row_value_length(value))))
            else:
                value_style = row[2] if len(row) > 2 else _BOX_VALUE_STYLE
                fragments.append((value_style, value.ljust(value_width)))
            fragments.append((_BOX_ACCENT_STYLE, " │\n"))
    fragments.append((_BOX_ACCENT_STYLE, "╰" + "─" * (content_width + 2) + "╯"))

    # file=sys.stdout is explicit on purpose: print_formatted_text's default output target
    # is a singleton cached the first time anything in the process calls it, bound to
    # whatever sys.stdout was AT THAT TIME - later reassigning sys.stdout (e.g. redirecting
    # it) would otherwise silently stop being respected. Passing file= makes this box always
    # write to the current sys.stdout, which is the behavior a CLI tool should have anyway.
    if _BOX_CAPTURE is not None:
        _BOX_CAPTURE.append(fragments)       # the caller lays several boxes out itself
        return
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=sys.stdout)


def _print_table(title: "str | None", headers: list, rows: list, footer: str = None) -> None:
    """Print a tabulated box in the same rounded-corner, orange-accent style as _print_box: an
    optional centered title (None: no title row), a header row (the column names, in the
    label style) and one line per row, with no lines inside the box - columns are left-aligned
    and separated by blank space, each as wide as its widest cell (headers included) - and an
    optional footer line.

    :param rows: a list of tuples with one string per header, or (cells, style) pairs where
      style colors the whole row (e.g. _BOX_ERROR_STYLE for a row that needs attention).
    """
    normalized = []
    for row in rows:
        cells, row_style = row if (len(row) == 2 and isinstance(row[0], (tuple, list))) \
            else (row, _BOX_VALUE_STYLE)
        normalized.append(([str(c) for c in cells], row_style))
    column_count = len(headers)
    gap = "   "
    widths = [max([len(headers[i])] + [len(cells[i]) for cells, _ in normalized])
              for i in range(column_count)]
    table_width = sum(widths) + len(gap) * (column_count - 1)
    inner = max(table_width, len(footer or ""), len(title or ""))

    def _row(cell_styles):
        fragments = [(_BOX_ACCENT_STYLE, "│ ")]
        for i, (style, text) in enumerate(cell_styles):
            if i:
                fragments.append((_BOX_VALUE_STYLE, gap))
            fragments.append((style, text.ljust(widths[i])))
        fragments.append((_BOX_VALUE_STYLE, " " * (inner - table_width)))
        fragments.append((_BOX_ACCENT_STYLE, " │\n"))
        return fragments

    fragments = [(_BOX_ACCENT_STYLE, "╭" + "─" * (inner + 2) + "╮\n")]
    if title is not None:
        left_pad = max(0, (inner - len(title)) // 2)
        fragments += [(_BOX_ACCENT_STYLE, "│ "),
                      (_BOX_ACCENT_STYLE, " " * left_pad + title
                       + " " * (inner - len(title) - left_pad)),
                      (_BOX_ACCENT_STYLE, " │\n")]
    fragments += _row([(_TABLE_HEADER_STYLE, h) for h in headers])
    for cells, row_style in normalized:
        fragments += _row([(row_style, c) for c in cells])
    if footer is not None:
        fragments += [(_BOX_ACCENT_STYLE, "│ "), (_BOX_VALUE_STYLE, footer.ljust(inner)),
                      (_BOX_ACCENT_STYLE, " │\n")]
    fragments.append((_BOX_ACCENT_STYLE, "╰" + "─" * (inner + 2) + "╯"))
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=sys.stdout)


_SHORT_SLOT_ID_CHARS = 6        # 3 bytes of the 16-byte slot id, as shown by `key list`
_MIN_SLOT_ID_PREFIX_CHARS = 4


def _fallback_suffix(path) -> str:
    """" - falling back to a passphrase." unless the Luggage has no passphrase slot (hardware-only), where
    there is nothing to fall back to and the closing message says so."""
    try:
        counts = cryptoluggage.Luggage.public_keyslot_counts(path)
    except Exception:
        counts = None
    if counts is not None and "passphrase" not in counts:
        return "."
    return " - falling back to a passphrase."


def _short_slot_id(slot_id: str) -> str:
    return slot_id[:_SHORT_SLOT_ID_CHARS]


def _compact_device_id(device_id: str) -> str:
    """The DEVICE column of `key list`: a hardware key's `fido:<product name>:<16 hex>` is cut to
    `fido:<first 8 hex>` (the unique part), so the table stays narrow. Everything else as it is."""
    if device_id and device_id.startswith("fido:") and device_id.count(":") >= 2:
        return "fido:" + device_id.rsplit(":", 1)[1][:8]
    return device_id


def _print_message_box(text: str, style: str = None, title: str = None) -> None:
    """Print a short interface message (the interactive shell's own dispatch-layer feedback -
    unrecognized command, bad parameters, secret not found - not a command's own output) in
    the same rounded-corner, orange-accent box style as cl info/help, instead of a bare
    print(). A separate, simpler box-drawing path from _print_box's - freeform wrapped text,
    no label/value columns or title, since these are plain sentences, not structured rows.

    :param style: text color for the message body (defaults to _BOX_WARN_STYLE - every
      current caller is a "that didn't work" nudge, not a success confirmation).
    :param title: an optional first line in the bold warning style (e.g. "Warning"), above the body.
      Body paragraphs starting with "• " are wrapped with a hanging indent, like a bullet list.
    """
    style = style if style is not None else _BOX_WARN_STYLE
    max_width = min(max(shutil.get_terminal_size().columns - 4, 20), 100)
    lines = []
    for paragraph in text.splitlines() or [""]:
        # The bootable-drive words stay on one line (textwrap does not break at a no-break space), to be accented below.
        paragraph = boot_media.HEADLINE.sub(lambda found: found.group().replace(" ", "\u00a0"), paragraph)
        if paragraph.startswith("• "):
            lines.extend(textwrap.wrap(paragraph, width=max_width, subsequent_indent="  ") or [""])
        else:
            lines.extend(textwrap.wrap(paragraph, width=max_width) or [""])
    content_width = max(len(line) for line in [*lines, title or ""])
    fragments = [(_BOX_ACCENT_STYLE, "╭" + "─" * (content_width + 2) + "╮\n")]
    if title:
        fragments += [(_BOX_ACCENT_STYLE, "│ "), (_KEY_STYLE, title.ljust(content_width)),
                      (_BOX_ACCENT_STYLE, " │\n")]
    for line in lines:
        line = line.ljust(content_width).replace("\u00a0", " ")
        fragments.append((_BOX_ACCENT_STYLE, "│ "))
        position = 0
        for found in boot_media.HEADLINE.finditer(line):
            fragments += [(style, line[position:found.start()]), (_BOX_ACCENT_STYLE, found.group())]
            position = found.end()
        fragments.append((style, line[position:]))
        fragments.append((_BOX_ACCENT_STYLE, " │\n"))
    fragments.append((_BOX_ACCENT_STYLE, "╰" + "─" * (content_width + 2) + "╯"))
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=sys.stdout)


def _print_error_line(text: str, arguments: list = None) -> None:
    """One error line, shown under the syntax box it is about (one blank line between them): an
    accented "Error:" then the text in the regular colour.

    :param arguments: the command's mandatory argument names in order; each `<name>` in the text
      is then set in that argument's colour, the same as in the syntax box above."""
    text = _shown(text)
    styles = {f"<{_shown(name)}>": style for name, style in zip(arguments or (), _ARG_STYLES)}
    fragments = [(_BOX_ACCENT_STYLE, "Error: ")]
    for piece in re.split(r"(<[^<>\s]+>)", text):
        fragments.append((styles.get(piece, _BOX_VALUE_STYLE), piece))
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=sys.stdout)


# Which cryptoluggage release first introduced each on-disk format_version, so `cl info` can
# show a range alongside the bare number. Keep this updated whenever a new format_version
# ships - values are bare version strings ("4.0.0"), the ">=" and "luggage" wording live in
# _format_version_label() itself, not baked into these constants.
_FORMAT_VERSION_SINCE_VERSION = {
    1: "0.0.1",
    2: "4.0.0",
}


def _format_version_label(format_version: int) -> str:
    """The format version as shown (CLI and web): just the number."""
    return str(format_version)


_KEYSLOT_KIND_NAMES = {"passphrase": "passphrase", "fido2": "fido2 (hardware key)",
                       "fido2-nopin": "fido2-nopin", "fido2-pin": "fido2-pin",
                       "tpm2": "tpm2 (TPM)", "passkey": "passkey (browser)", "unreadable": "unreadable"}


def _keyslot_counts(luggage) -> "dict | None":
    """{type: count} of an OPEN Luggage's keyslots (a slot whose label cannot be read counts
    as "unreadable"), or None for a format_version 1 Luggage / if the slots cannot be listed.
    Types live only inside each slot's encrypted label, so this needs an authenticated
    session - which is why the unauthenticated `cl info <path>` never shows it."""
    try:
        slots = luggage.list_keyslots()
    except (KeyslotError, ValueError):
        return None
    counts = {}
    for slot in slots:
        kind = "unreadable" if "private_info_error" in slot else slot.get("type")
        counts[kind] = counts.get(kind, 0) + 1
    return counts


def _format_keyslot_counts(counts: dict) -> str:
    """"3 (1 passphrase, 1 fido2 (hardware key), 1 tpm2 (TPM))": the total, then each type."""
    if not counts:
        return "0"
    return (f"{sum(counts.values())} ("
            + ", ".join(f"{n} {_KEYSLOT_KIND_NAMES.get(k, k)}" for k, n in counts.items()) + ")")


def _format_luggage_id_display(luggage_id: str) -> str:
    """Human-facing display for a luggage_id in a table row: the raw value for a
    format_version 1 uuid (32 hex chars - short enough to print directly), or a short
    SHA-256 fingerprint for a format_version 2 ML-DSA-87 public key (5184 hex chars - not
    reasonable to print raw in a table box, the same convention SSH/TLS use for long public
    keys). `--json` output always keeps the full raw value (see print_luggage_info) - this
    helper is for the table box only."""
    if luggage_id is not None and len(luggage_id) == 5184:
        fingerprint = hashlib.sha256(bytes.fromhex(luggage_id)).hexdigest()[:16]
        return f"sha256:{fingerprint} (ML-DSA-87 identity, fingerprint)"
    return luggage_id


def _fragment_lines(fragments: list) -> list:
    """Split a box's (style, text) fragments into one fragment list per terminal line."""
    lines = [[]]
    for style, text in fragments:
        parts = text.split("\n")
        for number, part in enumerate(parts):
            if number:
                lines.append([])
            if part:
                lines[-1].append((style, part))
    return lines


def _plain_length(fragment_line: list) -> int:
    return sum(len(text) for _style, text in fragment_line)


def _footer_fragments(footer: str) -> list:
    """A footer line as styled fragments: a leading "Usage:" in the accent colour."""
    footer = _shown(footer)
    if footer.startswith("Usage:"):
        return [(_BOX_ACCENT_STYLE, "Usage:"), (_BOX_VALUE_STYLE, footer[len("Usage:"):])]
    return [(_BOX_VALUE_STYLE, footer)]


def _print_info_boxes(boxes: list, footer: str = None) -> None:
    """Print the info boxes (each a list of sections + widths for _print_box). On a terminal wide
    enough for it, they are laid out as the second column with the wordmark and the padlock as
    the first; otherwise one after the other, with the wordmark centred above them if a help
    screen asked for one (_BOX_PRELUDE). footer is a line of text under the last box, in the
    same column."""
    global _BOX_CAPTURE, _BOX_PRELUDE
    _BOX_CAPTURE = []
    try:
        for sections, widths in boxes:
            _print_box(sections, widths=widths)
    finally:
        captured, _BOX_CAPTURE = _BOX_CAPTURE, None
    right = []
    for number, fragments in enumerate(captured):
        if number:
            right.append([])
        right.extend(_fragment_lines(fragments))
    if footer:
        right.extend([[], _footer_fragments(footer)])
    left = [*_LOGO_LINES, "", *_LOGO_PADLOCK_LOCKED]
    left_width = max(len(line) for line in left)
    right_width = max((_plain_length(line) for line in right), default=0)
    gap = 3
    out = sys.stdout
    if shutil.get_terminal_size().columns >= left_width + gap + right_width:
        _BOX_PRELUDE = None
        # Whichever column is shorter is centred vertically against the other.
        rows = max(len(left), len(right))
        left_top, right_top = (rows - len(left)) // 2, (rows - len(right)) // 2
        for row in range(rows):
            left_index, right_index = row - left_top, row - right_top
            text = left[left_index] if 0 <= left_index < len(left) else ""
            fragments = [(_BOX_ACCENT_STYLE, text.ljust(left_width + gap))]
            if 0 <= right_index < len(right):
                fragments.extend(right[right_index])
            print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=out)
        return
    if _BOX_PRELUDE is not None:
        prelude, _BOX_PRELUDE = _BOX_PRELUDE, None
        prelude(right_width)
    for number, fragments in enumerate(captured):
        if number:
            print(flush=True)
        print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=out)
    if footer:
        print(flush=True)
        print_formatted_text(prompt_toolkit.formatted_text.FormattedText(_footer_fragments(footer)),
                             file=out)


def print_luggage_info(info: dict = None, as_json: bool = False,
                       check_updates: bool = False, include_system: bool = True) -> None:
    """Print the dict returned by Luggage.inspect() - see there for exactly which keys can
    be present and when - and a "System info" section describing the currently-running
    environment (never mixed into the Luggage's own info or its --json output, since that's
    not something about the file) as two separate boxes, one per section, printed one after
    the other. Both boxes share one column width (see _box_widths) computed across both
    sections' rows, so they still line up with each other exactly as if they were one box.

    :param info: the dict from Luggage.inspect(), or None if no luggage_path was given - in
      that case only the System info section is shown, plus a usage reminder (regardless of
      as_json, since there is no Luggage to describe as JSON without a path).
    :param as_json: if True (and info is not None), print info itself as JSON instead of a
      box - only the Luggage's own public information.
    :param check_updates: if True, System info's library version rows also query PyPI for
      the latest release and are colored OK/WARN accordingly - see _system_info_rows. The
      only case where cl info touches the network at all; False by default.
    :param include_system: False skips the System info box, for a caller that already
      printed it (see _print_system_banner) and only wants the Luggage's own box now.
    """
    if info is None:
        _print_info_boxes([([("System info", _system_info_rows(check_updates=check_updates))], None)],
                          footer="Usage: cl info <luggage_path> to inspect a specific Luggage file.")
        return

    if as_json:
        # row_ids is an internal implementation detail (raw sentinel row ids like -1/-4),
        # not something either view needs to report on - just the file count.
        print(json.dumps({k: v for k, v in info.items() if k != "row_ids"}, indent=2))
        return

    size_text = (f"{info['file_size_bytes']} bytes "
                f"({_format_size_human(info['file_size_bytes'])})")
    # How much `cl compact` would give back, folded into the Size row itself rather than a
    # separate row - it's a property of the same number, not a separate fact. Unauthenticated
    # like the rest of Size/Files: it comes from sqlite's own freelist bookkeeping, not from
    # anything encrypted (see Luggage.reclaimable_bytes_of). Colorless - a large figure is
    # normal right after deleting a lot, and compaction happens on its own soon enough; it's
    # information, not a warning.
    if "reclaimable_bytes" in info:
        reclaimable = info["reclaimable_bytes"]
        percentage = (100.0 * reclaimable / info["file_size_bytes"]
                      if info["file_size_bytes"] else 0.0)
        size_text += f", {_format_size_human(reclaimable)} reclaimable ({percentage:.1f}%)"
    rows = [("Name", info["name"]),
            ("Size", size_text),
            ("SHA-256", info["sha256"])]
    if "error" in info:
        rows.append(("Error", info["error"]))
    else:
        # format_version 2's file_row_count is None from Luggage.inspect() alone (it cannot
        # tell files, decoys and everything else apart without the master key, by design) -
        # show that honestly rather than printing "None" or a bogus count. An
        # already-authenticated caller (an open session, `cl info --check`) overrides it
        # with the real count instead (see _authenticated_file_count) before this is ever
        # called. format_version 1's own row ids ARE visible pre-passphrase, so Files is
        # unconditional for them.
        files_text = (str(info["file_row_count"]) if info["file_row_count"] is not None
                     else "hidden (format_version 2 does not reveal this without the "
                          "passphrase)")
        rows.append(("Files", files_text))
        # Unlike Files (visible from row roles alone, no passphrase needed, format_version
        # 1/2 only - see Luggage.inspect()), the actual secret count requires an
        # authenticated session:
        # shown only when info["secret_count"] was set by a caller that already has one -
        # the interactive `info` command (always authenticated) or `cl info --check` (the
        # one bare-CLI case that asks for a passphrase).
        if "secret_count" in info:
            rows.append(("Secrets", str(info["secret_count"])))
        if "params_error" in info:
            rows.append(("Parameters", f"could not be read - {info['params_error']}"))
        else:
            # OK (green) if this is as good as an actual, reachable upgrade would get it,
            # WARN (amber) otherwise - a nudge towards `cl open --legacy`/`cl key pass`, not
            # a claim that the current choice is unsafe. Deliberately NOT
            # LuggageParams.current_format_version directly - see
            # _ACHIEVABLE_FORMAT_UPGRADE_TARGET's own comment.
            best_format_version = _ACHIEVABLE_FORMAT_UPGRADE_TARGET.get(
                info["format_version"], info["format_version"])
            format_style = (_BOX_OK_STYLE if info["format_version"] == best_format_version
                            else _BOX_WARN_STYLE)
            rows.append(("Format version", _format_version_label(info["format_version"]),
                        format_style))
            # KDF itself is colorless: format_version already carries the OK/WARN nudge above,
            # and `cl create`/`cl open --legacy` all default to the best KDF alongside
            # the best format_version - coloring both would just repeat the same nudge twice.
            # Only worth a row when it is NOT the default every new Luggage gets (argon2id, 2 GiB, 1 pass, 4 lanes):
            # an old pbkdf2 file or custom Argon2 settings. A default KDF is not information.
            _default_kdf = (info["kdf"] == "argon2id" and info.get("argon2_memory_cost_kib") == 2097152
                            and info.get("argon2_time_cost") == 1 and info.get("argon2_parallelism") == 4)
            if not _default_kdf:
                _low_memory = (info["kdf"] == "argon2id"
                               and info.get("argon2_memory_cost_kib") == LuggageParams.low_memory_argon2_memory_cost_kib
                               and info.get("argon2_time_cost") == LuggageParams.low_memory_argon2_time_cost)
                rows.append(("KDF", info["kdf"] + (" (low-memory)" if _low_memory else "")))
                if info["kdf"] == "argon2id":
                    rows.append(("  Argon2id memory cost", f"{info['argon2_memory_cost_kib']} KiB"))
                    rows.append(("  Argon2id time cost", str(info["argon2_time_cost"])))
                    rows.append(("  Argon2id parallelism", str(info["argon2_parallelism"])))
            # There is deliberately no separate "Envelope" row any more: envelope encryption
            # (a random master key wrapped under keyslots) IS part of what format_version 2
            # means, so the "Format version" row above already says it, and its OK/WARN styling
            # is already the nudge towards `cl open --legacy` that a v1 Luggage needs. How many
            # keyslots a Luggage has stays behind the passphrase, in `key list` - never in this
            # unauthenticated box.
            if info["format_version"] >= 2:
                rows.append(("Luggage ID",
                             _format_luggage_id_display(info.get("luggage_id"))
                             or "(none - predates item 16)"))
                # Like the secret count, only known to a caller that already has an open
                # session (types are inside the encrypted labels): never in a bare `cl info`.
                if info.get("keyslot_counts") is not None:
                    rows.append(("Keyslots", _format_keyslot_counts(info["keyslot_counts"])))
                elif info.get("keyslot_counts_public") is not None:
                    # No session: only what the file's plaintext structure shows (see
                    # Luggage.public_keyslot_counts) - inferred, unauthenticated.
                    rows.append(("Keyslots (public)",
                                 _format_keyslot_counts(info["keyslot_counts_public"])))
            else:
                rows.append(("Luggage ID", "N/A (format v1)"))
            # Rollback check is shown for every format_version, not just >= 2, so its absence
            # for v1 (which has no manifest/generation counter to check against - see
            # ROADMAP.md's rollback-detector item) reads as an explicit "not applicable", not
            # as a row that silently vanished. Once an AUTHENTICATED comparison is available
            # (rollback_check - set from Luggage.rollback_check_at_open right after a normal
            # open/auto-display, or from a fresh check_rollback_detector() call for
            # `cl info --check`'s read-only path): amber "not present" (no local record to
            # compare against at all - new machine, cleared local state, or a legitimate
            # passphrase change since - an ordinary, human-explainable situation, not a
            # verdict on the Luggage itself), red "invalid" (an ACTUAL detected rollback - see
            # PossibleRollbackDetected), or green "valid" (a verified, un-rolled-back record).
            #
            # Without that (bare `cl info`, no --check, no passphrase asked), a PASSWORD-LESS
            # signal is still available - Luggage.inspect()'s "rollback_quick_status" (2026-
            # 10-17): internally "green" (the file's current bytes are IDENTICAL to what this
            # machine last safely saw) or "blue" (the file HAS changed since then - an
            # ordinary write looks the same as an actual rollback here; only --check, which
            # compares the real encrypted generation counter, can tell them apart) - shown as
            # "valid"/"unverified" (same words as the authenticated case below, since this is
            # the same question, just answered with a weaker, password-less guarantee).
            # "unknown" with a record file present means the record exists but failed to
            # verify (corrupted, or signed under a stale/different key) - also "unverified",
            # amber instead of blue; "not present" (no record file at all) is its own case.
            if info["format_version"] < 2:
                rows.append(("Rollback check", "N/A (format v1) (>= v4.0.0)"))
            else:
                rollback_check = info.get("rollback_check")
                if rollback_check is not None:
                    if rollback_check["recorded_generation"] is None:
                        rows.append(("Rollback check", "not present", _BOX_WARN_STYLE))
                    elif rollback_check["rollback_detected"]:
                        rows.append(("Rollback check", "invalid", _BOX_ERROR_STYLE))
                    else:
                        rows.append(("Rollback check", "valid", _BOX_OK_STYLE))
                else:
                    quick_status = info.get("rollback_quick_status")
                    if quick_status == "green":
                        rows.append(("Rollback check", "valid", _BOX_OK_STYLE))
                    elif quick_status == "blue":
                        rows.append(("Rollback check", [
                            (_BOX_INFO_STYLE, "unverified"),
                            (_BOX_VALUE_STYLE, " (run --check)"),
                        ]))
                    elif info.get("rollback_record_present"):
                        rows.append(("Rollback check", [
                            (_BOX_WARN_STYLE, "unverified"),
                            (_BOX_VALUE_STYLE, " (run --check)"),
                        ]))
                    else:
                        rows.append(("Rollback check", "not present", _BOX_WARN_STYLE))

    # Lead with identity/trust at a glance (owner's request) - Name, Files, Luggage ID,
    # SHA-256, Format version and Rollback check if present (they won't be if the file
    # couldn't even be read, or its params didn't parse) - everything else (Size,
    # Secrets/Error/Parameters, KDF and its Argon2id sub-rows) follows in its existing
    # relative order.
    _lead_labels = ("Name", "Files", "Secrets", "Luggage ID", "SHA-256", "Format version",
                    "Rollback check")
    _last_labels = ("Keyslots", "Keyslots (public)")
    rows = ([row for label in _lead_labels for row in rows if row[0] == label]
           + [row for row in rows if row[0] not in _lead_labels + _last_labels]
           + [row for row in rows if row[0] in _last_labels])

    system_section = ("System info", _system_info_rows(check_updates=check_updates))
    luggage_section = ("Luggage info", rows)
    widths = _box_widths([system_section, luggage_section])
    if include_system:
        _print_info_boxes([([system_section], widths), ([luggage_section], widths)])
    else:
        _print_box([luggage_section], widths=_box_widths([luggage_section]))


def _print_system_banner() -> None:
    """The System info box, printed first by every `cl` command (ahead of any prompt) so the
    environment - versions, TPM/hardware-key support - is always in view, with the same
    OK/WARN/dev version coloring `cl info` shows. That coloring needs the latest released
    versions from PyPI: the same lookup `cl info` does by default, cached for the rest of the
    calendar day (so normally a local read), 2 s at most when it has to go to the network,
    and a single timeout even fully offline. CRYPTOLUGGAGE_NO_UPDATE_CHECK=1 skips it
    entirely (plain, uncolored version rows, no network access)."""
    check_updates = not os.environ.get("CRYPTOLUGGAGE_NO_UPDATE_CHECK")
    _print_box([("System info", _system_info_rows(check_updates=check_updates))])
    print(flush=True)


def _print_open_luggage_box(luggage, check_updates: bool = False,
                            include_system: bool = False) -> None:
    """The detailed Luggage info box for an already-opened (so, password-authenticated)
    Luggage - the same rows `info` shows in the interactive shell, including the secret count
    and the rollback check as it stood when this session opened."""
    info = cryptoluggage.Luggage.inspect(luggage.path)
    if info.get("format_version", 0) >= 2:
        info["rollback_check"] = luggage.rollback_check_at_open
        info["master_key_length_bytes"] = len(luggage._raw_master_key_bytes())
        info["file_row_count"] = _authenticated_file_count(luggage)
    info["secret_count"] = len(luggage.secrets)
    info["keyslot_counts"] = _keyslot_counts(luggage)
    print_luggage_info(info, check_updates=check_updates, include_system=include_system)
    print(flush=True)


def _authenticated_file_count(luggage) -> int:
    """How many real files this already-unlocked Luggage's encrypted filesystem holds -
    unlike Luggage.inspect()'s own file_row_count (which is always None for format_version
    2, since it has no master key to tell files, decoys and everything else apart), this is
    only ever called once a passphrase has already authenticated the session, so the real
    count is both knowable and safe to show."""
    return sum(1 for _ in luggage.encrypted_fs.root.get_descendents(
        get_files=True, get_dirs=False))


MIN_RECOMMENDED_PASSPHRASE_LENGTH = 12

try:
    import termios
except ImportError:
    termios = None


def _windows_piped_line() -> "bytearray | None":
    """One line of a stdin that is a pipe or a file, on Windows: getpass there reads the console whatever stdin is,
    unlike on POSIX. None anywhere else."""
    if not hostos.is_windows():
        return None
    try:
        mode = os.fstat(sys.stdin.fileno()).st_mode
    except (AttributeError, OSError, ValueError):
        return None
    if not (stat.S_ISFIFO(mode) or stat.S_ISREG(mode)):
        return None
    line = sys.stdin.buffer.readline()
    if not line:
        raise EOFError
    return bytearray(line.rstrip(b"\r\n"))


def getpass_bytes(prompt: str = "Password: ") -> bytearray:
    """Read a passphrase from the terminal into a mutable bytearray, without ever
    constructing an immutable Python str for it, so the caller can explicitly zero the
    buffer (zero_bytearray) once done with it - a plain str cannot be scrubbed: `del` only
    drops the reference, the original characters stay in memory until (and even after) GC.
    See README's memory-hygiene notes for the limits of this.

    POSIX, and only when stdin is a real tty (uses termios to disable echo while reading
    raw bytes from it). On Windows, on a console, the keys are read one character at a time (msvcrt) and
    encoded at once, which has the same guarantee. When stdin is not a
    tty (e.g. piped input, as the Docker-sandboxed legacy migration tool supports), falls back
    to getpass.getpass() and immediately copies its result into a bytearray - that fallback
    does NOT get the same guarantee, since the str getpass.getpass() returns already exists
    and cannot itself be scrubbed.
    """
    def _fallback():
        piped = _windows_piped_line()
        if piped is not None:
            return piped
        s = getpass.getpass(prompt)
        buf = bytearray(s.encode("utf-8"))
        del s
        return buf

    if termios is None:
        typed = hostos.read_secret_bytes(prompt, lambda text: (sys.stderr.write(text), sys.stderr.flush()))
        return _fallback() if typed is None else typed

    fd = sys.stdin.fileno()
    try:
        old_attrs = termios.tcgetattr(fd)
    except termios.error:
        # stdin is not a real tty (e.g. piped input) - termios can't disable echo on it.
        return _fallback()
    new_attrs = old_attrs[:]
    new_attrs[3] &= ~termios.ECHO  # lflags: disable echo
    buf = bytearray()
    try:
        termios.tcsetattr(fd, termios.TCSADRAIN, new_attrs)
        sys.stderr.write(prompt)
        sys.stderr.flush()
        while True:
            ch = os.read(fd, 1)
            if not ch or ch in (b"\n", b"\r"):
                break
            buf += ch
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_attrs)
        sys.stderr.write("\n")
    return buf


def zero_bytearray(buf: bytearray):
    """Overwrite buf in place with zero bytes. Best-effort: the OS may have already paged
    the underlying memory to disk, and this cannot reach copies made outside our control
    (e.g. inside the cryptography library's own C-level KDF calls) - see README."""
    buf[:] = bytes(len(buf))


def warn_if_weak_passphrase(passphrase):
    """Print a (non-blocking) warning if passphrase looks short. The KDF (PBKDF2/Argon2id)
    only slows down guessing a given passphrase - it cannot make a short/guessable one safe.
    Accepts a str or a bytes-like object (see getpass_bytes)."""
    if len(passphrase) < MIN_RECOMMENDED_PASSPHRASE_LENGTH:
        _print_message_box(
            f"That passphrase is only {len(passphrase)} characters long. "
            f"{MIN_RECOMMENDED_PASSPHRASE_LENGTH}+ is recommended: a strong key-derivation "
            f"function slows down guessing, but cannot make a short or guessable passphrase "
            f"safe. The secret editor can generate a strong random one.", title="Warning")


_STRENGTH_BAR_WIDTH = 16
# A full bar at 80 bits: roughly what MIN_RECOMMENDED_PASSPHRASE_LENGTH (12) characters drawn
# uniformly from upper+lower+digit+symbol (~95 - log2 ~6.57) already reaches (~79 bits) - a
# reasonable "you're in good shape" ceiling, not a hard security threshold.
_STRENGTH_BAR_MAX_BITS = 80.0

# A deliberately round, attacker-favorable (i.e. erring toward UNDERESTIMATING security)
# ballpark for an offline attacker's guess rate against THIS library's own default KDF
# (Argon2id, ~2 GiB memory cost - LuggageParams.default_argon2_memory_cost_kib): a per-guess
# memory requirement that large makes massive parallel/GPU/ASIC cracking far more expensive
# per guess than it would be against a fast hash, so even a well-resourced attacker is assumed
# capped at a few thousand guesses/second, not millions/billions. NOT a live benchmark (that
# would make this bar take real seconds to render after every keystroke) and NOT accurate at
# all for a weaker kdf="pbkdf2" or smaller argon2 cost settings - purely a ballpark for "how
# scared should I be of this passphrase specifically," same uncalibrated spirit as
# passphrase_bits itself.
_ASSUMED_OFFLINE_GUESSES_PER_SECOND = 1_000
_SECONDS_PER_HOUR = 3600
_SECONDS_PER_DAY = 24 * _SECONDS_PER_HOUR
_SECONDS_PER_MONTH = 30.44 * _SECONDS_PER_DAY  # average month length
_SECONDS_PER_YEAR = 365.25 * _SECONDS_PER_DAY
# Beyond this, "years" stops being a meaningful bucket - anchor to a well-known reference
# point instead (the age of the universe, ~13.8 billion years).
_AGE_OF_UNIVERSE_YEARS = 13_800_000_000


def _format_crack_time(bits: float, guesses_per_second: float = None) -> str:
    """A bucketed, interval-style ballpark (seconds / hours / days / months / years / "the
    age of the universe") for how long guesses_per_second (default:
    _ASSUMED_OFFLINE_GUESSES_PER_SECOND, this library's own Argon2id default) implies this
    search space would take to exhaust - a named interval, not a specific digit count: a
    precise-looking number (e.g. "~4 million years") overstates the accuracy of an
    already-uncalibrated ballpark built on an assumed, not measured, guess rate.

    Owner's explicit choice: the MOST conservative estimate, assuming a quantum-capable
    attacker. Grover's algorithm gives a quadratic speedup against exactly this kind of
    brute-force search - the number of guesses needed drops from 2**bits to sqrt(2**bits) ==
    2**(bits/2), i.e. the usable security is HALVED in bits. Applied unconditionally here
    (bits/2 below), even though whether this is practically realizable against a memory-hard
    KDF like Argon2id - building an efficient quantum oracle for it is believed to need far
    more coherent qubits than any known or near-term quantum computer has - is genuinely
    uncertain: the owner's call is to assume the worst case regardless, not to rely on that
    uncertainty for comfort.

    Works entirely in log10-space: bits can be arbitrarily large (a long pasted passphrase),
    and this must never risk OverflowError, or waste time computing an astronomical number,
    just to classify it into the top bucket.
    """
    if guesses_per_second is None:
        guesses_per_second = _ASSUMED_OFFLINE_GUESSES_PER_SECOND
    quantum_bits = bits / 2
    log10_years = (quantum_bits * math.log10(2) - math.log10(guesses_per_second)
                  - math.log10(_SECONDS_PER_YEAR))
    if log10_years >= math.log10(_AGE_OF_UNIVERSE_YEARS):
        return "the age of the universe"
    log10_seconds = log10_years + math.log10(_SECONDS_PER_YEAR)
    if log10_seconds < math.log10(_SECONDS_PER_HOUR):
        return "seconds"
    if log10_seconds < math.log10(_SECONDS_PER_DAY):
        return "hours"
    if log10_seconds < math.log10(_SECONDS_PER_MONTH):
        return "days"
    if log10_years < 0:
        return "months"
    return "years"


# `cl key list`'s DIFFICULTY column: a conservative (attacker-favorable) ballpark
# guesses/second achievable against ONE SLOT's own KDF cost settings alone - not a
# crack-time (that also needs the actual passphrase's entropy, which is never knowable
# after enrollment - only the KDF cost is, since it is stored in plaintext in the slot, see
# Luggage.list_keyslots's "params"). PBKDF2-HMAC-SHA256 has no memory-hardness at all, unlike
# Argon2id - a different, much faster-crackable regime, needing its own baseline rather than
# _ASSUMED_OFFLINE_GUESSES_PER_SECOND (which is specifically calibrated for Argon2id's memory
# cost). Anchored to a well-known, widely-cited real-world benchmark class rather than a
# guess: WPA2's own PBKDF2-HMAC-SHA1 (4096 iterations) cracks at roughly 1-2 million
# guesses/second on a single high-end consumer GPU in public hashcat-style benchmarks, which
# implies a raw throughput on the order of several billion underlying HMAC operations/second
# for that GPU - rounded here to 5 billion. A determined attacker with many such GPUs scales
# this up further, same caveat as everywhere else in this feature. Deliberately NOT the
# earlier, much-too-low value this constant originally had: that made a 1,000,000-iteration
# PBKDF2 slot look HARDER to attack than this library's own Argon2id default, which
# contradicts the well-established reason Argon2id was chosen as the default at all (memory-
# hardness resists GPU/ASIC parallelization far better than PBKDF2's lack of it) - caught by
# actually comparing the two outputs side by side, not just unit-testing each in isolation.
_ASSUMED_PBKDF2_RAW_OPS_PER_SECOND = 5_000_000_000


def _slot_guesses_per_second(params: dict) -> "float | None":
    """A ballpark guesses/second for ONE keyslot's own KDF cost settings (see
    _format_slot_difficulty). None for a slot with no KDF concept at all (FIDO2/TPM -
    hardware-bound, not a low-entropy secret run through a slow function at all)."""
    if not isinstance(params, dict) or not params:
        return None
    kdf = params.get("kdf")
    if kdf == "argon2id":
        memory_cost_kib = params.get("argon2_memory_cost_kib")
        time_cost = params.get("argon2_time_cost")
        if not memory_cost_kib or not time_cost:
            return None
        default_cost = (LuggageParams.default_argon2_memory_cost_kib
                        * LuggageParams.default_argon2_time_cost)
        slot_cost = memory_cost_kib * time_cost
        return _ASSUMED_OFFLINE_GUESSES_PER_SECOND * default_cost / slot_cost
    if kdf == "pbkdf2":
        iterations = params.get("master_key_iterations")
        if not iterations:
            return None
        return _ASSUMED_PBKDF2_RAW_OPS_PER_SECOND / iterations
    return None


def _format_slot_difficulty(params: dict) -> str:
    """`cl key list`'s DIFFICULTY column text: a crack-TIME ballpark bucket (same
    seconds/hours/days/months/years/"the age of the universe" scale _format_crack_time uses
    for a passphrase being typed), not a raw guesses/second rate - "-" for a slot with no
    KDF concept at all (FIDO2/TPM).

    This compounds TWO assumptions, not one, and is less certain than the strength bar's own
    estimate because of it: (1) _slot_guesses_per_second's per-guess cost, a genuine property
    of this slot alone (the KDF settings are stored in plaintext in the slot - see
    Luggage.list_keyslots), and (2) a REFERENCE passphrase strength this project's own
    MIN_RECOMMENDED_PASSPHRASE_LENGTH already targets (_STRENGTH_BAR_MAX_BITS, ~80 bits) -
    since the actual passphrase enrolled in this slot is never knowable after the fact, only
    its KDF cost is. A slot whose real passphrase is weaker than that reference would crack
    FASTER than shown here; one whose real passphrase is stronger would survive longer -
    this column only ever answers "assuming a reasonably strong passphrase was used, how
    much does THIS slot's own KDF cost help or hurt," not "how strong is this slot's actual
    passphrase" (unknowable).
    """
    rate = _slot_guesses_per_second(params)
    if rate is None:
        return "-"
    return _format_crack_time(_STRENGTH_BAR_MAX_BITS, guesses_per_second=rate)


def passphrase_bits(passphrase) -> float:
    """A rough, UNCALIBRATED entropy estimate in bits: len(passphrase) * log2(charset size),
    the charset inferred from which character classes appear (lowercase, uppercase, digit,
    space, other symbol). This is the textbook "assume every character was drawn uniformly at
    random from the charset it's a member of" estimate - it is optimistic for anything a human
    actually chose (dictionary words, names, patterns score far lower against real guessing
    than this number suggests), so it is shown as a nudge, not a certified strength score.
    There is no single agreed standard for this that doesn't need a dictionary/model (e.g.
    zxcvbn) - this project stays dependency-free and uses this well-known estimate instead.

    Accepts a str or a bytes-like object (see getpass_bytes).
    :return: bits >= 0.0 (0.0 for an empty passphrase).
    """
    text = (bytes(passphrase).decode("utf-8", errors="replace")
           if isinstance(passphrase, (bytes, bytearray)) else passphrase)
    if not text:
        return 0.0
    charset = 0
    if any(c.islower() for c in text):
        charset += 26
    if any(c.isupper() for c in text):
        charset += 26
    if any(c.isdigit() for c in text):
        charset += 10
    if any(c == " " for c in text):
        charset += 1
    if any(not c.isalnum() and not c.isspace() for c in text):
        charset += 32
    return len(text) * math.log2(max(charset, 1))


def print_low_memory_warning() -> None:
    """The warning printed when a luggage is created with --low-memory, before the passphrase is asked for."""
    memory_mib = LuggageParams.low_memory_argon2_memory_cost_kib // 1024
    default_mib = LuggageParams.default_argon2_memory_cost_kib // 1024
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText([
        (_BOX_WARN_STYLE, "⚠ Low-memory luggage. "),
        (_BOX_LABEL_STYLE,
         f"Argon2id will use {memory_mib} MiB and {LuggageParams.low_memory_argon2_time_cost} passes instead of "
         f"{default_mib} MiB and {LuggageParams.default_argon2_time_cost}: anyone who gets the file can try about 11 "
         f"times more passphrases in the same time. Use it only if this device cannot spare 2 GiB of RAM, and "
         f"choose a longer passphrase (the bar below counts the lower cost), or create the luggage with "
         f"--tpm-machine / --tpm-os / --fido2-nopin / --fido2-pin, which have no passphrase to guess."),
    ]), file=sys.stdout)
    print()


def print_strength_bar(passphrase, guesses_per_second: float = None) -> float:
    """Print a 16-column bar that fills with the passphrase's estimated strength (see
    passphrase_bits), colored red/amber/green, next to the bit estimate itself - in place of a
    long warning sentence. :return: the bit estimate, for a caller that wants to act on it."""
    bits = passphrase_bits(passphrase)
    filled = max(0, min(_STRENGTH_BAR_WIDTH,
                        round(_STRENGTH_BAR_WIDTH * bits / _STRENGTH_BAR_MAX_BITS)))
    style = (_BOX_ERROR_STYLE if bits < 40 else
            _BOX_WARN_STYLE if bits < 60 else _BOX_OK_STYLE)
    bar = "█" * filled + "░" * (_STRENGTH_BAR_WIDTH - filled)
    label = ("(empty)" if not passphrase else
            f"~{bits:.0f} bits (est. {_format_crack_time(bits, guesses_per_second)} to crack)")
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText([
        (style, bar), ("", f"  {label}"),
    ]), file=sys.stdout)
    return bits


def _styled_prompt(text: str, note: str = ""):
    """A prompt message: the question in bold, an optional dim note in parentheses (defaults,
    shortcuts), and an accent arrow. Leading spaces are kept so sub-prompts stay indented."""
    indent = text[:len(text) - len(text.lstrip())]
    question = text.strip().rstrip(":")
    fragments = [("", indent), ("bold", question)]
    if note:
        fragments.append((_BOX_LABEL_PLAIN_STYLE, f" ({note})"))
    fragments.append((_BOX_ACCENT_STYLE, " > "))
    return prompt_toolkit.formatted_text.FormattedText(fragments)


_KEY_MAX_WIDTH = 30
_KEY_LINE = re.compile(r"^(\s*[^\s:][^:\n]{0,%d}:)(.*)$" % (_KEY_MAX_WIDTH - 2))
_KEY_STYLE = "#ff9933 bold"
# Column headers of tables (key list ...): the same orange, paler.
_TABLE_HEADER_STYLE = "#C4884A bold"   # the dull orange of the owner's prompt and kitty tabs (happykitty)


def _key_fragments(line: str) -> list:
    """Style fragments for one text line: the `field:` part coloured, the rest plain."""
    match = _KEY_LINE.match(line)
    if match is None:
        return [("", line)]
    return [(_KEY_STYLE, match.group(1)), ("", match.group(2))]


class _UserValueCompleter(prompt_toolkit.completion.Completer):
    """Tab after `user:` in the secret editor completes from the `user:` values of the other
    secrets (most used first). Nothing else is completed."""

    _USER_LINE = re.compile(r"^(\s*user\s*:\s*)(\S*)$", re.IGNORECASE)
    _USER_VALUE = re.compile(r"^\s*user\s*:\s*(\S.*?)\s*$", re.IGNORECASE | re.MULTILINE)

    def __init__(self, other_texts):
        counts = {}
        for text in other_texts:
            for value in self._USER_VALUE.findall(text):
                counts[value] = counts.get(value, 0) + 1
        self._values = sorted(counts, key=lambda value: (-counts[value], value.lower()))

    def get_completions(self, document, complete_event):
        match = self._USER_LINE.match(document.current_line_before_cursor)
        if match is None:
            return
        typed = match.group(2)
        for value in self._values:
            if value.lower().startswith(typed.lower()) and value != typed:
                yield prompt_toolkit.completion.Completion(value, start_position=-len(typed))


class _KeyValueLexer(prompt_toolkit.lexers.Lexer):
    """Colours the `field:` part of every line in the secret editor."""

    def lex_document(self, document):
        lines = document.lines
        return lambda line_number: _key_fragments(lines[line_number])


def _tabulate_fields(text: str) -> list:
    """The lines of a secret as (plain line, length of its coloured `field:` prefix) with the
    names right-aligned (so the colons line up) and the values of consecutive `field: value` lines in one column (field names are at most
    _KEY_MAX_WIDTH characters). The column is shared by all blocks. A line that is not a `field: value` one belongs to the
    previous field, if there is one in the same block (a blank line ends the block), and is indented to
    sit under its value."""
    parsed = []
    for line in text.strip("\n\r \t").splitlines():
        match = _KEY_LINE.match(line)
        if match is not None:
            parsed.append(("field", match.group(1).strip(), match.group(2).strip()))
        else:
            parsed.append(("text", line, None))
    out = []
    block = []
    # One column for the whole text, so every block lines up with the others.
    all_keys = [len(item[1]) for item in parsed if item[0] == "field"]
    column = max(all_keys) + 1 if all_keys else 0

    def flush():
        seen_field = False
        for kind, first, second in block:
            if kind == "field":
                seen_field = True
                out.append(((first.rjust(column - 1) + " " + second).rstrip(), column - 1))
            elif seen_field:
                out.append((textwrap.indent(first.strip(), " " * column), 0))
            else:
                out.append((first, 0))
        block.clear()

    for item in parsed:
        if item[0] == "text" and not item[1].strip():
            flush()
            out.append(("", 0))
        else:
            block.append(item)
    flush()
    return out


def _print_titled_text_box(title: str, text: str) -> None:
    """The text inside an accent-coloured border with the title in the top edge, field values
    lined up (see _tabulate_fields). On a terminal only: when stdout is a pipe or file the text
    is printed bare, so scripts get the value without any border. A line wider than the
    terminal is wrapped at its edge."""
    if not sys.stdout.isatty():
        print(text)
        return
    width = max(20, shutil.get_terminal_size().columns - 4)
    lines = []
    for plain, key_length in _tabulate_fields(text) or [("", 0)]:
        chunks = [plain[i:i + width] for i in range(0, len(plain), width)] or [""]
        lines.extend((chunk, key_length if number == 0 else 0)
                     for number, chunk in enumerate(chunks))
    inner = min(max([len(plain) for plain, _k in lines] + [len(title) + 2]), width)
    top = f"╭─ {title} " + "─" * max(0, inner - len(title) - 1) + "╮"
    fragments = [(_BOX_ACCENT_STYLE, top + "\n")]
    for plain, key_length in lines:
        fragments.append((_BOX_ACCENT_STYLE, "│ "))
        if key_length:
            fragments.append((_KEY_STYLE, plain[:key_length]))
        fragments.append(("", plain[key_length:] + " " * (inner - len(plain))))
        fragments.append((_BOX_ACCENT_STYLE, " │\n"))
    fragments.append((_BOX_ACCENT_STYLE, "╰" + "─" * (inner + 2) + "╯"))
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=sys.stdout)


def _confirm_prompt(confirm_text: str):
    """The prompt of a typed confirmation: `Type exactly the following to proceed:` styled like
    a field name, the word to type after it on the same line in the regular colour."""
    return prompt_toolkit.formatted_text.FormattedText([
        (_KEY_STYLE, "Type exactly the following to proceed:"), ("", f" {confirm_text}\n"),
        (_BOX_ACCENT_STYLE, "> ")])


def _ask_line(prompt_text, note: str = "") -> str:
    """One line of (non-secret) input, at the prompt or from piped stdin; end of input reads as
    an empty answer. A plain string is styled by _styled_prompt (with the optional note)."""
    if isinstance(prompt_text, str):
        prompt_text = _styled_prompt(prompt_text, note)
    try:
        return prompt_toolkit.prompt(prompt_text) or ""
    except EOFError:
        return ""


def _ask_yes_no(prompt_text: str, default_yes: bool) -> bool:
    """A [Y/n] (default_yes) or [y/N] question; a blank answer (or end of input) takes the default."""
    answer = _ask_line(prompt_text, note="Y/n" if default_yes else "y/N").strip().lower()
    return default_yes if not answer else answer in ("y", "yes")


# Punctuation that a double click keeps inside one "word" in both kitty's and GNOME Terminal's defaults.
_WORD_PUNCTUATION = "-_.~@+=%#&?/"


def _generate_password(length: int = 32, alphabet_type: str = "full") -> str:
    """Build and return a random password string (CSPRNG via secrets.choice).

    alphabet_type: 'full' (80 chars, every common password-field symbol), 'alpha' (62 chars,
    letters+digits only), or 'safe' (74 chars, letters+digits+"-_.~@+=%#&?/" - exactly the
    punctuation that stays part of one double-click-selectable "word" in the default settings of
    kitty and GNOME Terminal, unlike 'full's brackets/parens/quotes - see ROADMAP.md).

    :raises ValueError: if alphabet_type is not one of the above.
    """
    alphabet_type = alphabet_type.strip().lower()
    if alphabet_type == "full":
        alphabet = r"!@#$%^&*()-_=+[]{}" + string.ascii_letters + string.digits
    elif alphabet_type == "alpha":
        alphabet = string.ascii_letters + string.digits
    elif alphabet_type == "safe":
        alphabet = string.ascii_letters + string.digits + _WORD_PUNCTUATION
    else:
        raise ValueError(f"Unrecognized password type {alphabet_type!r}. Supported types are "
                         f"'full', 'alpha' and 'safe'.")
    return ''.join(secrets.choice(alphabet) for _ in range(length))


_UNLOCKED_TEXT = "*click*"
_ACTIVE_WORKING = None


class _Working:
    """A one-line status for a step that can take a while (a key touch, a TPM round trip, the
    passphrase's key derivation): `Trying the TPM... ◓ 1.4s` animating on a real terminal, then
    replaced in place by the outcome (`*click*` / `Error (...)`). Without a terminal
    (piped, redirected, tests) nothing animates: the label is printed once and the outcome
    appended, so captured output stays plain text.

    Whatever must print or prompt while it runs (the FIDO2 touch prompt, a PIN prompt) calls
    _pause_working() first: the animation stops and the line is ended, so that output starts
    on a fresh line, and the outcome then follows on a line of its own."""
    FRAMES = "◐◓◑◒"

    def __init__(self, label: str):
        self.label = label
        self._stream = None
        self._animate = False
        self._thread = None
        self._stop = threading.Event()
        self._started = 0.0
        self._finished = False
        self._paused = False

    def __enter__(self) -> "_Working":
        self.start()
        return self

    def start(self) -> None:
        global _ACTIVE_WORKING
        self._stream = sys.stdout
        self._started = time.monotonic()
        self._animate = (bool(getattr(self._stream, "isatty", lambda: False)())
                         and os.environ.get("TERM") != "dumb")
        if self._animate:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        else:
            self._stream.write(self.label + " ")
            self._stream.flush()
        _ACTIVE_WORKING = self

    def _spin(self) -> None:
        frame = 0
        while not self._stop.wait(0.12):
            elapsed = time.monotonic() - self._started
            self._stream.write(f"\r{self.label} {self.FRAMES[frame % len(self.FRAMES)]} "
                               f"{elapsed:.1f}s\x1b[K")
            self._stream.flush()
            frame += 1

    def _halt(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None

    def pause(self) -> None:
        if self._finished or self._paused:
            return
        self._halt()
        self._stream.write((f"\r{self.label}\x1b[K" if self._animate else "") + "\n")
        self._stream.flush()
        self._paused = True

    def finish(self, text: str) -> None:
        global _ACTIVE_WORKING
        if self._finished:
            return
        self._finished = True
        self._halt()
        if _ACTIVE_WORKING is self:
            _ACTIVE_WORKING = None
        if self._animate:       # a real terminal: the bootable-drive words of a TPM refusal, bold in the accent colour
            text = boot_media.HEADLINE.sub("\x1b[1;38;2;255;85;0m\\g<0>\x1b[0m", text)
        if self._paused or not self._animate:
            self._stream.write(text + "\n")
        else:
            self._stream.write(f"\r{self.label} {text}\x1b[K\n")
        self._stream.flush()

    def unlocked(self) -> None:
        """Finishes the status line with "*click*" (no logo: the output stays concise)."""
        self.finish(_UNLOCKED_TEXT)

    def __exit__(self, exc_type, exc, tb) -> bool:
        if not self._finished:
            self.finish("Error" if exc_type is not None else "Done")
        return False


def _pause_working() -> None:
    if _ACTIVE_WORKING is not None:
        _ACTIVE_WORKING.pause()


class CliFido2Interaction(Fido2Interaction):
    """PIN entry for a FIDO2 key, via the CLI - reached only on a key whose own alwaysUv
    policy (or a PIN it already has configured) escalates past cryptoluggage's touch-only
    default (see ROADMAP.md's UV/PIN policy).

    Single-shot-with-memoization-until-rejection: a fresh-device enrollment genuinely needs
    several separate request_pin calls (CTAP 2.1 clears a pinUvAuthToken's mc/ga permissions
    after each operation, by design, so a token cannot be reused across them) - the entered
    PIN is re-offered to each one, but dropped for the rest of this command's run the instant
    reject_pin() is called (see _reject_pin_if_needed below) - so a PIN the key already
    ACCEPTED seconds earlier is never blindly retried, which could never decrement the
    key's own retry counter anyway.

    Honest residual, not claimed away: the PIN is held here as a plain str (get_pin_token()
    takes one) for the rest of this command's run - the same class of residual the README
    already documents for getpass.getpass() fallbacks.
    """

    # What each touch is for, by phase (set by the enrolment/creation flow; None = a plain unlock).
    _PHASE_TEXT = {
        "create": "to create this key's cryptoluggage credential",
        "check": "again, to check the new credential",
        "enrol": "to add it to this Luggage",
        "verify": "to check that it opens this Luggage on its own",
        "compare": "once more, touch only, to check that the PIN really protects the slot",
    }

    def __init__(self):
        self._pin = None
        # With announce=True (enrolment and creation) every touch says what it is for and is acknowledged once
        # received, so the user always knows what is happening and whether their touch registered.
        self.announce = False
        self.phase = None
        self._pending = False

    def prompt_up(self) -> None:
        _pause_working()
        if not self.announce:
            print("Touch your security key now...")
            return
        self.acknowledge_touch()
        why = self._PHASE_TEXT.get(self.phase)
        print("Touch your security key now" + (f" {why}" if why else "") + "...")
        self._pending = True

    def acknowledge_touch(self) -> None:
        """Say that the touch asked for last was received (announce mode only; a no-op otherwise)."""
        if self.announce and self._pending:
            self._pending = False
            print("  Touch received.")

    def request_pin(self, permissions, rp_id):
        if self._pin is not None:
            return self._pin
        _pause_working()
        buf = getpass_bytes(prompt="Security key PIN: ")
        try:
            self._pin = buf.decode("utf-8")
        finally:
            zero_bytearray(buf)
        return self._pin

    def request_uv(self, permissions, rp_id) -> bool:
        return True

    def reject_pin(self) -> None:
        self._pin = None


def _reject_pin_if_needed(interaction: "CliFido2Interaction", ex: Exception) -> None:
    """Best-effort: if ex (or anything it was raised from) is a CTAP PIN_INVALID/
    PIN_AUTH_INVALID/PIN_BLOCKED/PIN_AUTH_BLOCKED, drop the memoized PIN (see
    CliFido2Interaction) so it is never blindly re-offered. Never raises.

    Two ways to recognise one: the exception chain (`key add --fido2`'s KeyslotError is raised
    `from` the ClientError, whose .cause is the CtapError), and the message - the
    BadPasswordOrCorruptedException a failed open raises has NO chain to the CtapError
    (Luggage._master_key_from_keyslots catches and discards each factor's KeyslotError, and
    only folds the factor's last_error TEXT into its own message), but that text names the
    CTAP code (Fido2Factor formats it from CtapError.code.name), so the code names are
    looked for there too."""
    try:
        from fido2.ctap import CtapError
    except ImportError:
        return
    rejecting_codes = {CtapError.ERR.PIN_INVALID, CtapError.ERR.PIN_AUTH_INVALID,
                       CtapError.ERR.PIN_BLOCKED, CtapError.ERR.PIN_AUTH_BLOCKED}
    seen = set()
    cause = ex
    while cause is not None and id(cause) not in seen:
        seen.add(id(cause))
        if isinstance(cause, CtapError) and cause.code in rejecting_codes:
            interaction.reject_pin()
            return
        if any(code.name in str(cause) for code in rejecting_codes):
            interaction.reject_pin()
            return
        cause = getattr(cause, "cause", None) or cause.__cause__


_FIDO2_REMOVED_MESSAGE = ("`--fido2` no longer exists: use --fido2-nopin (touch only) or --fido2-pin "
                          "(touch + the key's PIN). Nothing was created or enrolled.")


def _find_fido2_slot(luggage, interaction):
    """The slot_id a connected FIDO2 key opens, trying the touch-only mode first and the PIN mode
    second, or None. Raises what find_keyslot_for_factor raises."""
    factor = None
    for uv in ("discouraged", "required"):
        factor = Fido2Factor(interaction=interaction, uv=uv, after=factor)      # after: one look-up, one wrong PIN
        found = luggage.find_keyslot_for_factor(factor)
        if found is not None:
            return found
    return None


def _fido2_udev_diagnostic() -> str:
    """A hint for `key add --fido2`/`cl open` when zero FIDO2 devices were found: true-positive
    check (ROADMAP.md) - a hidraw node whose report descriptor carries the FIDO usage-page
    byte triplet 06 D0 F1 exists but is not readable by this user. Best-effort; any error
    here just means no hint is printed (most Linux desktops have unrelated, root-only
    hidraw nodes for keyboards/mice with no FIDO usage page at all, which must NOT trigger
    this)."""
    try:
        base = "/sys/class/hidraw"
        if not os.path.isdir(base):
            return ""
        for name in os.listdir(base):
            desc_path = os.path.join(base, name, "device", "report_descriptor")
            try:
                with open(desc_path, "rb") as f:
                    descriptor = f.read()
            except OSError:
                continue
            if b"\x06\xd0\xf1" not in descriptor:
                continue
            try:
                with open(os.path.join("/dev", name), "rb"):
                    pass
            except PermissionError:
                return ("A FIDO-capable device is connected, but not readable by this "
                       "user - install libu2f-udev (Debian/Ubuntu) or libfido2/fido2-udev "
                       "(Fedora/Arch), then re-insert the key.")
            except OSError:
                continue
    except OSError:
        pass
    return ""


_SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
_SPINNER_INTERVAL_SECONDS = 0.08


def _run_with_spinner(fn, label):
    """Run fn() on a background thread while animating a small spinner (sober accent color,
    same palette as the info boxes) on the current line - a multi-second blocking call with
    no feedback at all reads as a hang. The line is cleared once fn() returns.
    :return: fn()'s return value.
    """
    result = {}

    def worker():
        result["value"] = fn()

    thread = threading.Thread(target=worker)
    thread.start()
    frame_index = 0
    line_width = 0
    while thread.is_alive():
        frame = _SPINNER_FRAMES[frame_index % len(_SPINNER_FRAMES)]
        line = f"{frame} {label}"
        line_width = max(line_width, len(line))
        print_formatted_text(
            prompt_toolkit.formatted_text.FormattedText(
                [(_BOX_ACCENT_STYLE, "\r" + line)]),
            end="", file=sys.stdout)
        frame_index += 1
        time.sleep(_SPINNER_INTERVAL_SECONDS)
    thread.join()
    print("\r" + " " * line_width + "\r", end="")
    return result["value"]


# format_version -> the best format_version an ACTUAL upgrade path can reach from it today
# (1 -> 2, via `cl open --legacy` - the original format_version 2 was removed
# entirely on 2026-10-10, and this redesign (format_version 4 at the time) was renumbered to
# 2 on 2026-10-13 for numbering continuity, see ROADMAP.md). A format_version not present
# here (2) has no further upgrade target, so it maps to itself - "already as good as it
# gets". Used by every "is this Luggage fully upgraded" display/nudge so none of them
# compare against LuggageParams.current_format_version directly - that constant says what a
# brand-new Luggage gets, never what an EXISTING one could actually be moved to (today the
# two happen to coincide, since 2 is both, but keeping this indirection means a future
# format_version 3 would not instantly make every format_version 2 Luggage look "not
# upgraded" either).
_ACHIEVABLE_FORMAT_UPGRADE_TARGET = {1: 2}


def print_upgrade_recommendation_if_needed(luggage):
    """After opening/creating a Luggage, print a brief, sober-colored recommendation to
    upgrade if it is not yet on the strongest format_version/kdf this cryptoluggage version
    supports (never for a freshly created one - create_new's own defaults already are that).
    Non-blocking (beyond the spinner-covered benchmark itself), informational only - never
    raises, never changes anything.

    Backed by a concrete, just-measured benchmark of how long deriving a key with the current
    strongest Argon2id settings takes on THIS machine right now
    (LuggageParams.benchmark_argon2id_seconds, shown with a spinner while it runs since it can
    take a few real seconds) - a real number for the decision, not an abstract "this may be
    slow" - particularly relevant on a memory-constrained device where the default 2 GiB
    memory cost could be a lot more than that.
    """
    # Deliberately NOT LuggageParams.current_format_version directly - see
    # _ACHIEVABLE_FORMAT_UPGRADE_TARGET's own comment. For format_version 1 this now
    # correctly recommends the real, reachable target (2, via `cl open --legacy`).
    best_format_version = _ACHIEVABLE_FORMAT_UPGRADE_TARGET.get(
        luggage.params.format_version, luggage.params.format_version)
    if luggage.params.format_version >= best_format_version and luggage.params.kdf == "argon2id":
        return
    benchmark_seconds = _run_with_spinner(
        LuggageParams.benchmark_argon2id_seconds, "Benchmarking Argon2id on this machine...")
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText([
        (_BOX_WARN_STYLE, "⚠ Not fully upgraded "),
        (_BOX_LABEL_STYLE,
         f"(format_version {luggage.params.format_version}, kdf {luggage.params.kdf!r}). "
         f"Argon2id here: "),
        (_BOX_WARN_STYLE, f"{benchmark_seconds:.1f}s"),
        (_BOX_LABEL_STYLE, ". Upgrade: "),
        (_BOX_ACCENT_STYLE, "key pass"),
    ]), file=sys.stdout)
    print()


def print_tpm_os_incompatibility_warning_if_needed(luggage):
    """After a successful open, a compact, informational-only nudge for every enrolled TPM
    keyslot bound to the OS PCR bank that can no longer be unsealed right now (see
    Luggage._check_tpm_os_compatibility) - almost always a kernel/bootloader/Secure Boot change
    since enrollment. Never blocks anything: the Luggage already opened successfully through a
    different keyslot/factor, this is purely "you may want to re-enroll this one". Framed with
    a thin `<>` divider above and below, matching the owner's own requested shape, rather than
    the boxed style used for the System/Luggage info boxes - this is deliberately NOT another
    box, since it is an aside about something separate from the Luggage that was just opened.
    """
    slot_ids = getattr(luggage, "tpm_os_incompatible_slot_ids", None)
    if not slot_ids:
        return
    divider = prompt_toolkit.formatted_text.FormattedText([(_BOX_WARN_STYLE, "<>")])
    for slot_id in slot_ids:
        print_formatted_text(divider, file=sys.stdout)
        print_formatted_text(prompt_toolkit.formatted_text.FormattedText([
            (_BOX_WARN_STYLE, "⚠ "),
            (_BOX_LABEL_STYLE, f"Key {slot_id} is not compatible with the current OS "
                                "(re-enroll: "),
            (_BOX_ACCENT_STYLE, "key remove"),
            (_BOX_LABEL_STYLE, ", then "),
            (_BOX_ACCENT_STYLE, "key add --tpm-os"),
            (_BOX_LABEL_STYLE, ")."),
        ]), file=sys.stdout)
        print_formatted_text(divider, file=sys.stdout)
    print()


class SecretNotFoundError(Exception):
    def __init__(self, secret_name):
        super().__init__(f"Secret '{secret_name}' not found.")
        self.secret_name = secret_name


_PASSWORD_CHOICES = (
    ("64 chars, letters digits and - _ . ~ @ + = % # & ? /", 64, "safe"),
    ("32 chars, letters and digits", 32, "alpha"),
    ("32 chars, all symbols", 32, "full"),
    ("16 chars, letters and digits", 16, "alpha"),
)


def _icat_bytes(contents: bytes, columns: "int | None" = None) -> bool:
    """Display image bytes in the terminal by piping them to kitty's `kitten icat` (nothing
    touches the disk). columns, if given, caps the width in terminal cells. False (after
    saying why, on stderr) if `kitten` is missing or fails."""
    kitten = shutil.which("kitten")
    if kitten is None:
        print("`kitten` (from the kitty terminal) was not found on the PATH, so the image "
              "cannot be displayed.", file=sys.stderr)
        return False
    command = [kitten, "icat", "--stdin=yes"]
    if columns is not None:
        window = _terminal_window_size()
        if window is None or not window[2]:
            print("Could not determine the terminal's size in pixels; showing the image "
                  "at its default width.", file=sys.stderr)
        else:
            rows, cols, x_pixels, y_pixels = window
            columns = min(columns, cols)
            command += ["--use-window-size",
                        f"{columns},{rows},{x_pixels * columns // cols},{y_pixels}"]
    sys.stdout.flush()
    result = subprocess.run(command, input=contents)
    if result.returncode != 0:
        print("`kitten icat` failed (is this a kitty terminal, and is the file an image?).",
              file=sys.stderr)
        return False
    return True


def _fido2_enrol_problem(info, pin: bool) -> "str | None":
    """Why the key `info` (its GET_INFO answer) cannot be enrolled as a touch-only (or, with `pin`, touch + PIN) FIDO2
    keyslot, as the line to show; None when it can."""
    if "hmac-secret" not in info.extensions:
        return ("This device does not support the hmac-secret extension, which "
                "cryptoluggage needs - it cannot be used as a FIDO2 keyslot.")
    if not info.options.get("rk"):
        return ("This device does not support resident (discoverable) credentials, which "
                "cryptoluggage needs - it cannot be used as a FIDO2 keyslot.")
    if pin and not info.options.get("clientPin"):
        return ("This key has no PIN set, so it cannot be a fido2-pin key. Set one with "
                "`ykman fido access change-pin` and try again (or use --fido2-nopin). "
                "No keyslot was enrolled.")
    if not pin and info.options.get("alwaysUv"):
        return ("This key enforces user verification (alwaysUv), so it cannot give a touch-only "
                "slot. Use --fido2-pin, or turn alwaysUv off (`ykman fido config toggle-always-uv`). "
                "No keyslot was enrolled.")
    return None


class Main:
    def __init__(self, luggage):
        self.luggage = luggage
        # A fresh registry every time - command names are shared constants but their bound
        # targets differ per open Luggage, and several tests construct multiple Main instances
        # in the same process, which would collide on a single shared registry.
        self.fire = autofire.AutoFire()
        _register_categories(self.fire)
        self.fire.expose(self)

    @autofire.method("scat", "sprint", category="secrets", surfaces="shell")
    def print_secret(self, secret_key):
        """Show the contents of a secret, given its name or index.
        """
        secret_name = self.parse_secret_name_or_index(param=secret_key)
        _print_titled_text_box(secret_name, self.luggage.secrets[secret_name])

    @autofire.method("qr", category="secrets", surfaces="shell")
    def print_secret_qr(self, secret_key, prefix="pass:"):
        """Show the contents of a secret and display a QR for all '<prefix> <pass>' lines.
        By default, prefix is 'pass:'. Spaces between the prefix and the pass, and all spaces after the pass
        are automatically ignored."""
        colon_warn_text = prompt_toolkit.formatted_text.FormattedText([
            ("bold", "Warning: "),
            ("", f"prefix usually contains a colon (:), but yours doesn't ({prefix!r}) "
                 f"and the qr contains a possibly spurious colon as prefix."),
        ])

        secret_name = self.parse_secret_name_or_index(param=secret_key)
        if secret_key != secret_name:
            print(f"Showing secret '{secret_name}':")
        rexp = r"\s*" + str(prefix.replace(" ", r"\s*")) + r"\s*(.+)\s*"
        for line in self.luggage.secrets[secret_name].splitlines():
            print(line)
            match = re.match(rexp, line, re.IGNORECASE)
            if match:
                qr = qrcode.QRCode(version=7)
                qr.add_data(match.group(1))
                qr.make()

                if ":" not in prefix and match.group(1).strip().startswith(":"):
                    print_formatted_text(colon_warn_text)
                qr.print_ascii(invert=True)
                if ":" not in prefix and match.group(1).strip().startswith(":"):
                    print_formatted_text(colon_warn_text)

    @autofire.method("sset", category="secrets", surfaces="shell")
    def write_secret(self, secret_key):
        """Edit secret with name secret_key. If the name doesn't exist, a new one can be created.
        """
        try:
            secret_name = self.parse_secret_name_or_index(param=secret_key)
        except SecretNotFoundError as ex:
            secret_name = secret_key
        initial = self.luggage.secrets.get(secret_name, "")
        try:
            self.luggage.secrets[secret_name] = self._edit_text(secret_name, initial)
        except KeyboardInterrupt:
            print(f"Aborting editing of secret '{secret_name}'")

    def _edit_text(self, secret_name: str, initial: str):
        """The multiline editor for one secret's text. Ctrl+S saves, Ctrl+C cancels, Tab after `user:` completes from the other secrets, and
        Ctrl+G opens a short list of password types: pressing its number inserts a freshly
        generated password at the cursor."""
        picking = {"open": False}
        bindings = prompt_toolkit.key_binding.KeyBindings()

        @bindings.add("c-s")
        def _save(event):
            event.current_buffer.validate_and_handle()

        @bindings.add("escape", "enter")
        def _no_escape_enter(event):
            pass

        @bindings.add("c-g")
        def _toggle(event):
            picking["open"] = not picking["open"]

        def _is_picking():
            return picking["open"]

        for number, (_label, length, alphabet) in enumerate(_PASSWORD_CHOICES, start=1):
            @bindings.add(str(number), filter=prompt_toolkit.filters.Condition(_is_picking))
            def _insert(event, length=length, alphabet=alphabet):
                picking["open"] = False
                event.current_buffer.insert_text(
                    _generate_password(length=length, alphabet_type=alphabet))

        def message():
            muted = _BOX_LABEL_PLAIN_STYLE
            fragments = [(_TABLE_HEADER_STYLE, "Ctrl+S"), (muted, " save   "),
                         (_TABLE_HEADER_STYLE, "Ctrl+C"), (muted, " cancel   "),
                         (_TABLE_HEADER_STYLE, "Ctrl+G"),
                         (muted, " cancel the list\n" if picking["open"]
                          else " insert a generated password\n")]
            if picking["open"]:
                for number, (label, _length, _alphabet) in enumerate(_PASSWORD_CHOICES, start=1):
                    fragments += [("", "  "), (_BOX_ACCENT_STYLE, str(number)), ("", f"  {label}\n")]
            fragments.append((_BOX_ACCENT_STYLE, f"╭─ {secret_name} ─────\n│ "))
            return prompt_toolkit.formatted_text.FormattedText(fragments)

        def continuation(width, line_number, wrap_count):
            return prompt_toolkit.formatted_text.FormattedText([(_BOX_ACCENT_STYLE, "│ ")])

        try:
            return prompt_toolkit.prompt(
                message, multiline=True, default=initial, key_bindings=bindings,
                prompt_continuation=continuation, lexer=_KeyValueLexer(),
                completer=_UserValueCompleter(
                    [text for name, text in self.luggage.secrets.items() if name != secret_name]),
                complete_while_typing=False)
        finally:
            print_formatted_text(prompt_toolkit.formatted_text.FormattedText(
                [(_BOX_ACCENT_STYLE, "╰──────")]), file=sys.stdout)

    @autofire.method("sls", "slist", category="secrets", surfaces="shell")
    def list_secrets(self, filter=None):
        """List all secrets.

        If filter is provided, only secrets that contain that string in the name are shown
        (case-insensitive). A filter with a wildcard (`*`, `?` or `[...]`) is a glob matched against
        the whole name instead: `*.org`, `git*`."""
        if not self.luggage.secrets:
            print("No secrets stored.")
            return
        names = list(self.luggage.secrets)
        if filter:
            filter = filter.lower()
            is_glob = any(ch in filter for ch in "*?[")
            shown = [(i, n) for i, n in enumerate(names)
                     if (fnmatch.fnmatchcase(n.lower(), filter) if is_glob else filter in n.lower())]
        else:
            shown = list(enumerate(names))
        # Indices are right-aligned to the widest one shown, so the names line up.
        width = len(str(shown[-1][0])) if shown else 0
        # A "/" within the first 10 characters is a delimiter: those names are padded on the
        # left so all their delimiters line up vertically. A name without one is right-aligned as if it ended with a delimiter.
        prefix_lengths = {n: n.index("/") for _i, n in shown if "/" in n[:10]}
        pad = max(prefix_lengths.values(), default=0)
        for i, secret_name in shown:
            # A name without a delimiter is aligned as if it ended with one.
            indent = " " * max(0, pad - prefix_lengths.get(secret_name, len(secret_name)))
            print(f"[{i:>{width}}] {indent}{secret_name}")
        if filter and not shown:
            print(f"No secrets found matching filter {filter!r}.")

    @autofire.method("isecrets", "is", category="secrets", surfaces="shell")
    def import_secret_csv(self, csv_path, replace=False):
        """Import a CSV of secrets into the luggage: two columns per row, name and text.

        :param replace: overwrite existing secrets without asking. If not truthy (the
          default), importing a secret name that already exists in this luggage asks for a typed confirmation of how many would be
          overwritten. Pass `true` (`--replace` on the command line) to overwrite them
          outright.
        """
        replace = parse_bool_flag(replace)
        with open(os.path.expanduser(csv_path), "r", newline="", encoding="utf-8-sig") as secrets_file:
            raw_rows = list(csv.reader(secrets_file))
        rows = []
        for row_number, row in enumerate(raw_rows, start=1):
            if len(row) < 2:
                print(f"Warning: skipping malformed row {row_number} in {csv_path!r} "
                      f"(expected at least 2 columns, got {len(row)}).")
                continue
            rows.append((row[0], row[1]))
        existing_secret_count = sum(1 for n in dict(rows) if n in self.luggage.secrets)
        if existing_secret_count and not replace:
            if str(existing_secret_count) != prompt_toolkit.prompt(
                    f"About to overwrite {existing_secret_count} elements. Type {existing_secret_count} to confirm: "):
                print("Typed text did not match. (Nothing was inserted nor overwriten)")
                return False
        self.luggage.secrets.set_many(dict(rows))       # one write: all of the file, or nothing

    @autofire.method("esecrets", "es", category="secrets", surfaces="shell")
    def export_secret_csv(self, csv_path, force=False, secret=None):
        """Export all secrets (or just one, see `secret`) into an unencrypted CSV file: two
        columns, name and text.

        :param force: overwrite an existing file. If not truthy (the default), refuse to
          overwrite an existing file at csv_path.
        :param secret: export only this secret (its name or index).
        """
        csv_path = os.path.expanduser(csv_path)
        only_secret = None
        if secret is not None:
            try:
                only_secret = self.parse_secret_name_or_index(secret)
            except SecretNotFoundError:
                print(f"Secret {secret!r} not found. Nothing was exported.")
                return False
        if not parse_bool_flag(force) and os.path.exists(csv_path):
            print(f"{csv_path!r} already exists. Pass 'true' as the second argument (force) "
                  f"(--force on the command line) to overwrite. Nothing was exported.")
            return False
        rows_to_write = [(n, v) for n, v in sorted(self.luggage.secrets.items())
                         if only_secret is None or n == only_secret]
        # Without force the file is created exclusively: what appears after the look above (or a dangling link, which
        # it does not see) is neither truncated nor written through.
        try:
            fd = os.open(csv_path, os.O_WRONLY | os.O_CREAT
                         | (os.O_TRUNC if parse_bool_flag(force) else os.O_EXCL), 0o600)
        except FileExistsError:
            print(f"{csv_path!r} already exists; it is not overwritten. Nothing was exported.")
            return False
        with os.fdopen(fd, "w", newline="", encoding="utf-8") as secrets_file:
            writer = csv.writer(secrets_file)
            for name, value in rows_to_write:
                writer.writerow([name, value])

    @autofire.method("srm", "rmsecret", category="secrets", surfaces="shell")
    def delete_secret(self, secret_key, purge=False):
        """Delete a secret from the luggage given its name or its index.

        :param purge: rebuild the file at once, so that nothing of the secret stays in it (a big Luggage otherwise
          waits for more removals).
        """
        del self.luggage.secrets[self.parse_secret_name_or_index(secret_key)]
        if parse_bool_flag(purge):
            self._purge()

    def _purge(self):
        """What --purge does after a removal."""
        if hostos.is_windows():
            print("--purge is not available on Windows yet: the file is not rebuilt there.")
            return
        self.luggage.purge()

    @autofire.method("smv", "mvsecret", category="secrets", surfaces="shell")
    def rename_secret(self, secret_key, new_name):
        """Rename a secret.

        Refuses to overwrite an existing secret: delete the destination first with `secret rm`.
        """
        try:
            old_name = self.parse_secret_name_or_index(secret_key)
        except SecretNotFoundError as ex:
            print(f"{ex} Nothing was changed.")
            return False
        new_name = str(new_name).strip()
        if not new_name:
            print("The new name is empty. Nothing was changed.")
            return False
        if new_name == old_name:
            print("The new name is the same as the old one. Nothing was changed.")
            return False
        if new_name in self.luggage.secrets:
            print(f"A secret named {new_name!r} already exists; it is not overwritten. "
                  f"Delete it first with `secret rm` if you want to replace it.")
            return False
        # New name first, then drop the old one: a crash in between leaves both (never
        # neither). Attachments stay referenced by the new entry, so none is orphaned.
        self.luggage.secrets[new_name] = self.luggage.secrets[old_name]
        del self.luggage.secrets[old_name]
        print(f"Renamed {old_name!r} to {new_name!r}.")
        return True

    @autofire.method("secret-info", category="secrets", surfaces="shell", hidden=True)
    def secret_info(self):
        """Show how many secrets this Luggage holds and the total size of their values.

        Only counts and sizes are shown, never names or values."""
        total_bytes = sum(len(value.encode("utf-8")) for value in self.luggage.secrets.values())
        _print_box([("Secrets info", [
            ("Secrets", str(len(self.luggage.secrets))),
            ("Total size of values", f"{_format_size_human(total_bytes)} ({total_bytes} bytes)"),
        ])])

    @autofire.method("tree", category="files", surfaces="shell")
    def print_tree(self, filter=None):
        """Print a tree representation of the stored files.

        If filter is not None, only nodes containing that string in their paths are shown.
        """
        self.luggage.encrypted_fs.print_tree(filter_string=filter)

    @autofire.method("ls", "fls", category="files", surfaces="shell")
    def print_file_list(self, filter=None):
        """Print a list representation of the stored files.
        If filter is not None, only nodes containing that string in their paths
        are shown.
        """
        self.luggage.encrypted_fs.print_node_list(filter_string=filter)

    @autofire.method("ecp", category="files", surfaces="shell")
    def extract_file_or_dir(self, virtual_path, output_path, force=False):
        """Extract luggage's file at virtual_path into output_path in the disk.
        This method does not delete_node the file in the luggage.
        :param force: overwrite an existing file. If not truthy (the default), refuse to
          overwrite an existing file at output_path.
        """
        try:
            self.luggage.encrypted_fs.export(
                virtual_path=virtual_path, output_path=output_path, overwrite=parse_bool_flag(force))
        except BadPathException:
            print(f"Path {virtual_path!r} not found in the luggage (maybe a typo, or missing the parent folders?). "
                  f"Nothing was extracted.")
            return False
        except OverwriteRefuseError as ex:
            print(f"{ex} Pass 'true' as the third argument (force) (--force on the command "
                  f"line) to overwrite.")
            return False
        except NotRegularFileError as ex:
            print(f"Cannot extract to {ex.filename!r}: it is not a regular file. Nothing was written to it.")
            return False

    def _read_stored_file(self, virtual_path):
        """The bytes of the stored file at virtual_path, or None (after printing why, to stderr)
        if it does not exist or is a folder. Nothing is written to disk."""
        try:
            contents = self.luggage.encrypted_fs[virtual_path]
        except (KeyError, BadPathException):
            print(f"Path {virtual_path!r} not found in the luggage.", file=sys.stderr)
            return None
        if hasattr(contents, "children") or not isinstance(contents, (bytes, bytearray)):
            print(f"{virtual_path!r} is a folder, not a file.", file=sys.stderr)
            return None
        return bytes(contents)

    @autofire.method("cat", category="files", surfaces="shell")
    def cat_file(self, virtual_path):
        """Show a stored file's contents on the terminal, like cat. Nothing is written to disk.

        The raw bytes go to stdout, so `cl file cat <luggage_path> <path> > out` also works
        (the boxes printed on opening then go to stderr).
        """
        contents = self._read_stored_file(virtual_path)
        if contents is None:
            return False
        sys.stdout.flush()
        sys.stdout.buffer.write(contents)
        sys.stdout.buffer.flush()

    @autofire.method("icat", category="files", surfaces="shell")
    def icat_file(self, virtual_path, width=None):
        """Show a stored image on the terminal with kitty's `kitten icat`. Nothing is written
        to disk (the image is piped to icat).

        Needs the kitty terminal's `kitten` program on the PATH; otherwise nothing is shown.

        :param width: maximum width of the image, in terminal cells.
        """
        columns = None
        if width is not None:
            try:
                columns = int(width)
                if columns < 1:
                    raise ValueError
            except ValueError:
                print(f"Invalid width {width!r}: expected a positive number of columns.",
                      file=sys.stderr)
                return False
        contents = self._read_stored_file(virtual_path)
        if contents is None:
            return False
        return _icat_bytes(contents, columns)

    @autofire.method("icp", category="files", surfaces="shell")
    def insert_file_or_dir(self, disk_path, virtual_path):
        """Insert a disk's file or directory into the luggage's filesystem at virtual_path.
        """
        disk_path = os.path.expanduser(disk_path)
        _announce_import(disk_path)
        try:
            self.luggage.encrypted_fs[virtual_path] = os.path.expanduser(disk_path)
        except KeyboardInterrupt:
            print("\nImport cancelled; the luggage is unchanged.")
            return False
        except OverwriteRefuseError as ex:
            print(f"Path {ex.path!r} already exists in the luggage, refusing to overwrite. "
                  f"You can use `rm {ex.path}` to delete the existing file.")
            return False
        except BadPathException as ex:
            print(f"Error inserting {disk_path!r} into the luggage: {ex}.")
            return False

    @autofire.method("mv", "fmv", category="files", surfaces="shell")
    def move(self, source_path, target_path):
        """Move source_path into target_path in the luggage's filesystem.
        """
        try:
            self.luggage.encrypted_fs.move(source_path=source_path, target_path=target_path)
        except KeyError as ex:
            print(f"Error moving file: {ex} not found in the luggage.")
            return False
        except BadPathException as ex:
            print(f"Error moving file: {ex}.")
            return False
        except OverwriteRefuseError as ex:
            print(f"Error moving file: destination already exists and overwriting is refused. "
                  f"You can delete the destination first with `rm {ex.path}`.")
            return False

    @autofire.method("frm", "rm", category="files", surfaces="shell")
    def delete_node(self, virtual_path, purge=False):
        """Delete virtual_path from the luggage's filesystem.
        If virtual_path is a directory, all descendents are deleted recursively.

        :param purge: rebuild the file at once, so that nothing of what is deleted stays in it (a big Luggage otherwise
          waits for more removals).
        """
        try:
            target_node = self.luggage.encrypted_fs.get_node(virtual_path)
        except KeyError:
            raise cryptoluggage.BadPathException(f"Path {virtual_path} not found.")
        if not target_node.parent:
            raise cryptoluggage.BadPathException(f"Deleting root folder is not supported")

        deleting_nodes = sum(1 for _ in target_node.get_descendents(get_files=True, get_dirs=True))
        if str(deleting_nodes) == prompt_toolkit.prompt(
                f"About to delete {deleting_nodes} element{'s' if deleting_nodes > 1 else ''}. "
                f"Type {deleting_nodes} to confirm: "):
            del self.luggage.encrypted_fs[virtual_path]
            print(f"Deleted {target_node.path}.")
            if parse_bool_flag(purge):
                self._purge()
        else:
            print("Typed text did not match. (Nothing was deleted)")
            return False

    @autofire.method("file-info", category="files", surfaces="shell", hidden=True)
    def file_info(self):
        """Show how many files and folders this Luggage's encrypted filesystem holds, and
        the space its files take up (encrypted, as stored - the plaintext sizes would need
        decrypting every file, so they are not shown).

        Only counts and sizes are shown, never names or contents."""
        root = self.luggage.encrypted_fs.root
        files = list(root.get_descendents(get_files=True, get_dirs=False))
        dirs = [d for d in root.get_descendents(get_files=False, get_dirs=True) if d is not root]
        stored_bytes = 0
        if self.luggage.params.format_version == 2:
            # node.token_id is a logical item id here (resolved through the central index),
            # never a direct token_store row id - see model.File/Attachment's own docstrings
            # and ROADMAP.md's structural privacy redesign. Summed over each file's own rows
            # instead of the v1 query below, which would silently match nothing here.
            sizes = self.luggage._v2_stored_sizes([node.token_id for node in files])
            stored_bytes = sum(sizes[node.token_id] for node in files)
        else:
            cursor = self.luggage.db_conn.cursor()
            for node in files:
                row = cursor.execute("SELECT LENGTH(token) FROM token_store WHERE id=?",
                                     (node.token_id,)).fetchone()
                stored_bytes += int(row[0]) if row and row[0] is not None else 0
        _print_box([("Files info", [
            ("Files", str(len(files))),
            ("Folders", str(len(dirs))),
            ("Stored size (encrypted)", f"{_format_size_human(stored_bytes)} ({stored_bytes} bytes)"),
        ])])

    @autofire.method("key-pass", category="keyslots", surfaces="shell", hidden=True)
    def change_password(self) -> bool:
        """Change the luggage's passphrase.

        An open luggage allows key changes without re-authentication: the current passphrase is not asked for, only the
        new one, twice. It changes the passphrase keyslot that opened this luggage; opened another way, the only
        passphrase keyslot there is (one is added if there is none; refused if there are several).

        Also resets the kdf/argon2 settings to this cryptoluggage version's current
        strongest (Argon2id by default) regardless of what this Luggage used before - a
        routine passphrase change is also an opportunity to bring an old/weaker kdf up to
        today's best. Upgrading an old format happens only when opening (`cl open --legacy`).

        :return: True if the passphrase was actually changed; False if the command was aborted for any reason (declined confirmation,
          mismatched passphrases) - used by the one-shot `cl key pass` to report an
          accurate exit code; ignored by the interactive shell.
        """
        new_passphrase = getpass_bytes(prompt="New passphrase: ")
        confirm_passphrase = getpass_bytes(prompt="Repeat new passphrase: ")
        try:
            if new_passphrase != confirm_passphrase:
                print("Passwords do not match. Try again.")
                return False
            warn_if_weak_passphrase(new_passphrase)

            # No backup copy is written: the re-key is a single database transaction (all or
            # nothing), so an interruption leaves the file as it was.
            try:
                self.luggage.change_passphrase(new_passphrase)
            except KeyslotError as ex:           # several passphrase keyslots, none of which opened this luggage
                _print_message_box(str(ex))
                return False
            print("Passphrase changed successfully.")
            # Re-keying rewrites every row anyway, so the
            # marginal cost of also compacting is small - unlike an ordinary single-secret
            # write, which is deliberately gated behind compact()'s automatic thresholds.
            self.luggage.compact(force=True)
            return True
        finally:
            zero_bytearray(new_passphrase)
            zero_bytearray(confirm_passphrase)

    @autofire.method("info", category="luggage", surfaces="shell")
    def print_info(self, quiet=False):
        """Show information about this open Luggage and the running environment.

        The same System info/Luggage info boxes `cl info <path>` prints, plus the Rollback
        check's actual comparison result (format_version >= 2 only) automatically, without an
        extra passphrase prompt (`cl info --check` needs one; this session already is one).
        Also queries PyPI for the latest released cryptoluggage/cryptography versions, same as
        `cl info`'s own default - results are cached for the rest of the calendar day, so this
        is normally a fast, local lookup, not a fresh network call every time. Pass
        quiet=true to skip it.

        Uses Luggage.rollback_check_at_open - the check as it stood right when this session
        opened - rather than re-running check_rollback_detector() here, which would just
        report "valid" forever after the first call (the local record self-heals to match
        during open, so a live recheck can never again show "not present"/"invalid" for the
        rest of this session)."""
        self._print_session_info(quiet=quiet, include_system=True)

    def _print_session_info(self, quiet: bool, include_system: bool) -> None:
        info = cryptoluggage.Luggage.inspect(self.luggage.path)
        if info.get("format_version", 0) >= 2:
            info["rollback_check"] = self.luggage.rollback_check_at_open
            info["master_key_length_bytes"] = len(self.luggage._raw_master_key_bytes())
            info["file_row_count"] = _authenticated_file_count(self.luggage)
        info["secret_count"] = len(self.luggage.secrets)
        info["keyslot_counts"] = _keyslot_counts(self.luggage)
        print_luggage_info(info, check_updates=not quiet, include_system=include_system)

    @autofire.method("check", category="luggage", surfaces="shell")
    def check_luggage(self):
        """Decrypt and validate every entry in this Luggage, and report the rollback check.

        Nothing is modified. The rollback check compares this Luggage's generation with the
        record this machine keeps of the newest one it has opened (format_version 2 and up), as
        it stood when this session opened - the same value `info` shows, since the record
        updates itself during the open. It is not a signature-chain check: the Luggage keeps
        no chain of its own for you to verify.
        """
        try:
            result = self.luggage.check()
        except (cryptoluggage.BadPasswordOrCorruptedException,
                cryptoluggage.LuggageIntegrityError) as ex:
            print(f"Check FAILED: {ex}")
            return False
        manifest_note = (
            "manifest verified." if result["manifest_verified"] else
            "format_version 1 has no manifest, so a deleted row cannot be detected this way.")
        print(f"Check OK: format_version {result['format_version']}, "
              f"{result['checked_rows']} entries decrypted successfully; {manifest_note}")
        rollback = getattr(self.luggage, "rollback_check_at_open", None)
        if result["format_version"] < 2 or rollback is None:
            print("Rollback check: N/A (format_version 1 has no generation counter).")
        elif rollback["recorded_generation"] is None:
            print("Rollback check: not present - this machine has no record of this Luggage to "
                  "compare against yet (new machine, cleared local state, or a passphrase "
                  "change since).")
        elif rollback["rollback_detected"]:
            print(f"Rollback check: INVALID - this Luggage is at generation "
                  f"{rollback['current_generation']}, behind the {rollback['recorded_generation']} "
                  f"this machine has seen before: it may have been replaced by an older copy.")
            return False
        else:
            print(f"Rollback check: valid (generation {rollback['current_generation']}).")
        return True

    @autofire.method("backup", category="luggage", surfaces="shell")
    def backup_luggage(self, dest_path, force=False):
        """Write a copy of this Luggage's secrets and files to dest_path, as a NEW Luggage.

        The copy is independent: it has its own id and master key and is opened with a new
        password that is asked for here (twice) - not with this Luggage's. Because its id
        differs, this Luggage's TPM and hardware-key keyslots do not exist on the copy and
        cannot open it: enroll them again on the copy with `key add --tpm-machine` / `key add --fido2-nopin|--fido2-pin`.
        :param force: overwrite an existing file. If not truthy (the default), refuse to
          overwrite an existing file at dest_path.
        """
        dest_path = os.path.expanduser(dest_path)
        if os.path.exists(dest_path) and not parse_bool_flag(force):
            print(f"{dest_path!r} already exists. Pass 'true' as the second argument (force) "
                  f"(--force on the command line) to overwrite. Nothing was backed up.")
            return False
        hardware = {}
        try:
            for slot in self.luggage.list_keyslots():
                if slot.get("type") in ("tpm2", "fido2", "passkey"):
                    hardware[slot["type"]] = hardware.get(slot["type"], 0) + 1
        except KeyslotError:
            pass
        message = (
            "The backup is a new, independent Luggage with a different id: it is opened with "
            "the new password you enter now, not with this Luggage's keys. Any TPM key will "
            "not work on it (its id differs), and neither will hardware-key keyslots; enroll "
            "them again on the copy with `key add --tpm-machine` / `key add --fido2-nopin|--fido2-pin`.")
        if hardware:
            found = " and ".join(f"{n} {name}" for name, n in (
                ("TPM keyslot(s)", hardware.get("tpm2")),
                ("hardware-key keyslot(s)", hardware.get("fido2")),
                ("passkey keyslot(s)", hardware.get("passkey"))) if n)
            message += f" This Luggage has {found} that will not be carried over."
        _print_message_box(message, style=_BOX_INFO_STYLE)
        password = getpass_bytes("New password for the backup: ")
        confirmation = getpass_bytes("Confirm the new password: ")
        try:
            if password != confirmation:
                print("Passwords do not match. Nothing was backed up.")
                return False
            warn_if_weak_passphrase(password)
            try:
                self.luggage.clone_to(dest_path, password, overwrite=parse_bool_flag(force))
            except (OverwriteRefuseError, ValueError) as ex:
                print(f"{ex} Nothing was backed up.")
                return False
            except SideFilesNotRestoredError as ex:
                print(f"Nothing was backed up. {ex}")       # last: it ends with where the kept files are
                return False
        finally:
            zero_bytearray(password)
            zero_bytearray(confirmation)
        print(f"Backed up to {dest_path} as a new Luggage (different id, opened with the new "
              f"password).")
        return True

    @autofire.method("compact", category="luggage", surfaces="shell")
    def compact_luggage(self, force=True):
        """Reclaim unused space in this Luggage's file.

        Deleting or replacing secrets and files frees sqlite pages inside the .lug file, but
        does not shrink the file itself - compaction rewrites it without them. It is atomic:
        the compacted copy is built alongside the original and swapped in only once it has
        passed an integrity check, so an interruption leaves the original untouched.

        This also happens automatically (format_version 2 and up) once enough has been freed,
        so you rarely need to run it by hand - see 'Reclaimable space' in `info`.
        :param force: true (the default) compacts unconditionally. Pass false to compact only
          if the automatic thresholds are already met, and do nothing otherwise.
        """
        forced = parse_bool_flag(force)
        result = self.luggage.compact(force=forced)
        if not result["compacted"]:
            if result.get("unsupported"):
                print(result["unsupported"])
                return
            if forced:      # compaction ran, and the rebuilt copy was not smaller: the file was kept
                print(f"Nothing to compact: the file ({_format_size_human(result['size_before'])}) cannot be made "
                      f"smaller.")
                return
            print(f"Nothing to compact: only "
                  f"{_format_size_human(result['reclaimable_before'])} reclaimable out of "
                  f"{_format_size_human(result['size_before'])}. Pass 'true' as the first "
                  f"argument (force) at the prompt, or drop --lazy on the command line, to "
                  f"compact anyway.")
            return
        saved = result["size_before"] - result["size_after"]
        print(f"Compacted: {_format_size_human(result['size_before'])} -> "
              f"{_format_size_human(result['size_after'])} "
              f"({_format_size_human(saved)} reclaimed).")

    @autofire.method("key-list", category="keyslots", surfaces="shell", hidden=True)
    def list_keyslots(self, identify=False):
        """List the keyslots that can unlock this Luggage.

        A keyslot is one independent way in: a passphrase today, a FIDO2 hardware security
        key, or the TPM in a later version. They all wrap the same master key, so any one of
        them opens the Luggage on its own, and adding or removing one never re-encrypts its
        contents. Every format_version 2 Luggage has keyslots; a format_version 1 one has
        none at all (open it once with `cl open --legacy` to move it to format_version 2).

        Each slot's type and device fingerprint are decrypted with the master key here - they
        are never stored in the clear, so nobody who cannot already open this Luggage can tell
        which (or whose) keys are enrolled in it, or even what kind of key they are.

        DIFFICULTY is a conservative, ballpark ESTIMATED crack time (same seconds/hours/days/
        months/years/"the age of the universe" scale the strength bar uses while typing a
        passphrase) for ONLY this slot's own KDF cost, against an assumed reference
        passphrase (this project's own recommended strength, not the real one - unknowable
        after enrollment) - "-" for FIDO2/TPM, which have no KDF concept at all (see
        _format_slot_difficulty).

        :param identify: also say which keyslot a connected FIDO2 key opens. If true,
          touch a connected FIDO2 key (one touch, a PIN prompt only if the key's own policy demands it) and say which keyslot it opens - the
          master-key-authenticated version of "is this physical device the one behind slot N",
          not a plaintext comparison.
        """
        try:
            slots = self.luggage.list_keyslots()
        except KeyslotError as ex:
            _print_message_box(str(ex))
            return
        identified_slot_id = None
        identify_attempted = False
        if parse_bool_flag(identify):
            try:
                identified_slot_id = _find_fido2_slot(self.luggage, CliFido2Interaction())
                identify_attempted = True
            except (KeyslotError, Fido2NotAvailableError) as ex:
                print(f"Could not identify a connected FIDO2 key: {ex}")
        rows = []
        counts = {}
        for slot in slots:
            # DIFFICULTY is a property of the plaintext params alone - available even for a
            # slot whose label does not decrypt (params lives in the plaintext structure,
            # not inside the label - see Luggage.list_keyslots).
            difficulty = _format_slot_difficulty(slot.get("params") or {})
            short_id = _short_slot_id(slot["slot_id"])
            if "private_info_error" in slot:
                # A slot's type lives only inside its label, so an unreadable label means the
                # type is genuinely unknown here - there is no plaintext copy to fall back on.
                rows.append(((short_id, "unknown", "-", "-", difficulty,
                              f"UNREADABLE PRIVATE INFO ({slot['private_info_error']})", "-"),
                             _BOX_ERROR_STYLE))
                counts["unreadable"] = counts.get("unreadable", 0) + 1
                continue
            kind = slot.get("type")
            details = []
            if kind == "fido2":
                # What opening it asks of you: the key's touch, plus its PIN only for a fido2-pin slot.
                pin_slot = slot.get("uv") == "required"
                kind = "fido2-pin" if pin_slot else "fido2-nopin"
                details.append("touch + PIN" if pin_slot else "touch only")
            elif kind == "tpm2":
                details.append(f"bind {slot.get('pcr_binding')}, {slot.get('auth_scope')}")
            elif kind == "passkey":
                # Opens in the browser page (cl gui); from the command line only when it is on a roaming security key.
                details.append("touch + PIN/biometric" if slot.get("uv") == "required" else "touch only")
                details.append("security key" if slot.get("attachment") == "cross-platform"
                               else "this device" if slot.get("attachment") == "platform" else "browser")
            counts[kind] = counts.get(kind, 0) + 1
            # creation_date: the current field name; created: what a slot enrolled before the
            # rename still carries.
            created = str(slot.get("creation_date") or slot.get("created") or "-")
            created = created[:16].replace("T", " ") if len(created) >= 16 else created
            # "hostnames" (a list) is what dev builds wrote on 2026-11-01 before it became one node.
            host = slot.get("hostname") or next(iter(slot.get("hostnames") or []), None) or "-"
            rows.append(((short_id, kind, _compact_device_id(slot.get("device_id")) or "-", host, difficulty,
                          "; ".join(details) or "-", created), _BOX_VALUE_STYLE))
        summary = "Summary: " + (_format_keyslot_counts(counts) if counts else "no keyslots") + "."
        if not rows:
            print("No keyslots.")
            return
        _print_table("Keyslots - independent ways to unlock this Luggage's secrets and files",
                    ["ID", "TYPE", "DEVICE", "HOST", "DIFFICULTY", "DETAILS", "CREATED (UTC)"],
                    rows)
        print(summary)
        if parse_bool_flag(identify) and identify_attempted:
            if identified_slot_id is not None:
                print(f"The connected FIDO2 key opens keyslot {_short_slot_id(identified_slot_id)}.")
            else:
                print("No enrolled keyslot is opened by the connected FIDO2 key.")

    def _ask_choice(self, title: str, options: list) -> "str | None":
        """A numbered menu at the prompt: options is a list of (name, description); the answer
        is a number or a name. None (after saying so) after three invalid answers."""
        print(title)
        for number, (name, description) in enumerate(options, 1):
            print(f"  {number}) {name} - {description}")
        names = [name for name, _ in options]
        for _ in range(3):
            answer = _ask_line(f"Choose 1-{len(options)}: ").strip().lower()
            if answer.isdigit() and 1 <= int(answer) <= len(options):
                return names[int(answer) - 1]
            if answer in names:
                return answer
            print(f"Type a number from 1 to {len(options)}, or one of: {', '.join(names)}.")
        print("No valid choice was made. No keyslot was enrolled.")
        return None

    @autofire.method("key-add", category="keyslots", surfaces="shell", hidden=True)
    def add_key(self, password: bool = False, fido2_nopin: bool = False,
                fido2_pin: bool = False, tpm_machine: bool = False,
                tpm_os: bool = False, tpm_session: bool = False,
                no_auth: bool = False, passkey: bool = False, touch_only: bool = False) -> bool:
        """Add a key: a password (a passphrase you type), a FIDO2 hardware security key (touch
        only, or touch + its PIN), this machine's TPM, or a passkey on a roaming security key.

        An open luggage allows key changes without re-authentication: only what enrolling the new
        key needs is asked.

        Step by step when no kind is given: asks for the kind, then (tpm only) its scope.
        Given directly (at most one), skips straight to that kind's own flow and its
        confirmations - e.g. `key add --tpm-machine` enrolls a machine-bound TPM key with no
        prompts beyond its own typed confirmation; `key add` alone is the full guided wizard.

        :param password: add a passphrase keyslot (short form: `pass`).
        :param fido2_nopin: add a FIDO2 security key that opens with a touch only.
        :param fido2_pin: add a FIDO2 key that opens with a touch and its PIN. The key
          must already have a PIN.
        :param tpm_machine: add a TPM key bound to the firmware (PCR 0-3).
        :param tpm_os: add a TPM key bound to the boot chain (PCR 4,7).
        :param tpm_session: add a TPM key that works until the next reboot.
        :param passkey: add a passkey kept on a roaming security key (WebAuthn PRF, relying party
          localhost): it opens from the command line while the key is plugged in, and from the
          browser page of the web interface. A passkey held by a device or an account is added there.
        :param touch_only: with --passkey, enrol without the key's PIN even though it has one (a touch opens it). Needed
          for keys that cannot make the PIN count: those are refused otherwise.
        :param no_auth: TPM machine/os only: seal with PCR alone, no auth file. ("no extra
          key" opt-in): seals with PCR alone, no local auth-secret file at all - booting into the right PCR state is the
          only gate, nothing to lose/sync/leak. Refused for tpm_session (there is nothing that
          actually expires at reboot under PCR alone - see Tpm2Factor's own docstring) and for
          the other kinds.
        :return: True if a key was enrolled; False if aborted.
        """
        chosen = [name for name, on in (("--password", password), ("--fido2-nopin", fido2_nopin),
                                        ("--fido2-pin", fido2_pin),
                                        ("--tpm-machine", tpm_machine), ("--tpm-os", tpm_os),
                                        ("--tpm-session", tpm_session), ("--passkey", passkey)) if on]
        if len(chosen) > 1:
            print(f"Give at most one kind of key, got {', '.join(chosen)}. "
                  "No keyslot was enrolled.")
            return False
        if no_auth and (password or fido2_nopin or fido2_pin or tpm_session or passkey):
            if tpm_session:
                print("--no-auth cannot be combined with --tpm-session: 'session' only means "
                      "anything because the local auth secret (tmpfs) is what expires at "
                      "reboot - a PCR-only slot has nothing that actually expires then. Choose "
                      "--tpm-machine or --tpm-os for a --no-auth key, or drop --no-auth for a "
                      "real session key. No keyslot was enrolled.")
            else:
                print("--no-auth only applies to --tpm-machine and --tpm-os. "
                      "No keyslot was enrolled.")
            return False
        if not chosen:
            kind = self._ask_choice("What kind of key?", [
                ("password", "a passphrase you type"),
                ("tpm-machine", "this machine's TPM; lapses if the firmware changes (PCR 0-3)"),
                ("tpm-os", "this machine's TPM; lapses if the boot chain changes (PCR 4,7)"),
                ("tpm-session", "this machine's TPM; works until the next reboot"),
                ("fido2-nopin", "a FIDO2 security key, touch only"),
                ("fido2-pin", "a FIDO2 security key, touch + its PIN"),
                ("passkey", "a passkey on a roaming security key (also opens in the web interface)")])
            if kind is None:
                return False
            if no_auth and kind == "tpm-session":
                return self.add_key(tpm_session=True, no_auth=True)   # prints the refusal
            tpm_machine, tpm_os, tpm_session = (kind == "tpm-machine", kind == "tpm-os",
                                                kind == "tpm-session")
            password = kind == "password"
            fido2_nopin, fido2_pin = kind == "fido2-nopin", kind == "fido2-pin"
            passkey = kind == "passkey"
        if password:
            return self.add_keyslot()
        if passkey:
            return self.add_passkey(touch_only=touch_only)
        if fido2_nopin or fido2_pin:
            return self.trust_hw_key(pin=fido2_pin)
        return self.add_tpm(machine=tpm_machine, os=tpm_os, session=tpm_session,
                            no_auth=no_auth)

    def add_keyslot(self) -> bool:
        """Enroll an additional passphrase that can also unlock this Luggage.

        The Luggage's contents are not re-encrypted and the existing keyslots keep working -
        this only wraps the same master key one more time, so it is instant regardless of how
        large the Luggage is. Use `key remove` to remove one again.

        :return: True if a keyslot was enrolled; False if the command was aborted.
        """
        new_passphrase = getpass_bytes(prompt="Passphrase for the new keyslot: ")
        confirm_passphrase = getpass_bytes(prompt="Repeat it: ")
        try:
            if new_passphrase != confirm_passphrase:
                print("Passphrases do not match. No keyslot was enrolled.")
                return False
            warn_if_weak_passphrase(new_passphrase)
            try:
                slot_id = self.luggage.enroll_keyslot(PassphraseFactor(new_passphrase))
            except KeyslotError as ex:
                _print_message_box(str(ex))
                return False
            print(f"Enrolled keyslot {_short_slot_id(slot_id)}. It can now open this Luggage on its own.")
            return True
        finally:
            zero_bytearray(new_passphrase)
            zero_bytearray(confirm_passphrase)

    def _resolve_slot_id(self, text: str, slots: list = None) -> "str | None":
        """The full slot_id that text names: a full id, or a unique prefix of at least
        _MIN_SLOT_ID_PREFIX_CHARS characters (`key list` shows the first 6). None, after
        saying why, when there is no such keyslot or the prefix matches several."""
        if slots is None:
            try:
                slots = self.luggage.list_keyslots()
            except KeyslotError as ex:
                _print_message_box(str(ex))
                return None
        text = (text or "").strip().lower()
        ids = [slot.get("slot_id") for slot in slots]
        if text in ids:
            return text
        matches = [i for i in ids if len(text) >= _MIN_SLOT_ID_PREFIX_CHARS
                   and i.startswith(text)]
        if len(matches) == 1:
            return matches[0]
        if matches:
            print(f"{text!r} matches several keyslots ({', '.join(_short_slot_id(i) for i in matches)}"
                  "); type more of the id. Nothing was removed.")
        else:
            print(f"There is no keyslot {text!r}. Run `key list` to see the slot ids. "
                  "Nothing was removed.")
        return None

    def revoke_keyslot(self, slot_id: str, force: bool = False) -> bool:
        """Remove one keyslot, so whatever it held no longer opens this Luggage.

        Run `key list` first to see the slot ids. Not a command of its own: `key remove` is
        the user-visible front-end.

        The last remaining keyslot cannot be revoked - that would leave this Luggage with no
        way in at all, permanently. Note this removes a way in; it does not re-key the
        contents, so it is not a remedy for a master key someone already extracted.

        Keyslot revocation guard (ROADMAP.md, three tiers beyond the always-on "never leave
        zero keyslots" rule the library itself enforces): revoking down to only a
        session-scoped slot with no passphrase is refused outright (a guaranteed lockout on
        a short timer); revoking down to a persistent non-passphrase slot (or slots) with no
        passphrase is allowed, but needs a typed confirmation (or --force).

        :param force: skip the tier-3 typed confirmation - for the one-shot CLI surface,
          where no interactive prompt is assumed.
        :return: True if the keyslot was revoked; False if the command was aborted.
        """
        slot_id = self._resolve_slot_id(slot_id)
        if slot_id is None:
            return False
        # No re-authentication, as for every key change: an open luggage is enough. For removal this
        # was already the owner's call on 2026-11-01 (someone who lost a passphrase must be able to
        # clean up its keyslot from a TPM or FIDO2 session). The typed confirmations below and the
        # never-remove-the-last-slot rule still apply.
        try:
            slots = self.luggage.list_keyslots()
        except KeyslotError as ex:
            _print_message_box(str(ex))
            return False
        remaining = [slot for slot in slots if slot.get("slot_id") != slot_id]
        if remaining and not any(slot.get("type") == "passphrase" for slot in remaining):
            # TPM slots report their scope as "auth_scope" (label_extra); this used to read
            # "scope", a key no slot has, so the refusal below could never fire.
            session_scoped = [slot for slot in remaining
                              if (slot.get("auth_scope") or slot.get("scope")) == "session"]
            if len(session_scoped) == len(remaining):
                print("Refusing: revoking this keyslot would leave the Luggage "
                      "passphrase-free with only a session-scoped slot remaining, which "
                      "stops working at the very next reboot by design - a guaranteed "
                      "lockout on a short timer, not a risk worth weighing. Enroll a "
                      "persistent keyslot first.")
                return False
            fido2_remaining = [slot for slot in remaining if slot.get("type") == "fido2"]
            device_ids = {slot.get("device_id") for slot in fido2_remaining}
            if len(fido2_remaining) == len(remaining) and len(device_ids) == 1:
                device_id = next(iter(device_ids))
                product = fido2_remaining[0].get("product") or "this key"
                confirm_text = "LOSE"
                warning_text = (
                    f"After this, the only way to open this Luggage will be {product!r} "
                    f"(device {device_id}).\n"
                    "• No passphrase, no backup key.\n"
                    "• Losing, resetting, or breaking it (including automatically, after 8 wrong "
                    "PIN attempts from ANY application) loses this Luggage permanently.")
            else:
                confirm_text = "NOPASS"
                names = ", ".join(
                    f"{slot.get('type')} (device {slot.get('device_id')})"
                    if slot.get("device_id") else str(slot.get("type"))
                    for slot in remaining)
                os_bound_warning = ""
                if all(slot.get("type") == "tpm2" and slot.get("pcr_binding") == "os"
                       for slot in remaining):
                    # Tier 4 (ROADMAP.md): layered onto tier 3, not a blocking tier of its own.
                    os_bound_warning = (
                        "\n• The only remaining slot is a TPM slot bound to the boot "
                        "chain (bind=os), the binding most likely to lapse soon: any routine "
                        "bootloader/Secure Boot update can silently stop it working, so it "
                        "should not be relied on as a real fallback.")
                warning_text = (
                    f"After this, this Luggage will have no passphrase - only: {names}."
                    f"{os_bound_warning}")
            if not parse_bool_flag(force):
                _print_message_box(warning_text, style=_BOX_VALUE_STYLE, title="Warning")
                typed = prompt_toolkit.prompt(
                    _confirm_prompt(confirm_text))
                if typed != confirm_text:
                    print("Typed text did not match. Keyslot not revoked.")
                    return False
        try:
            self.luggage.revoke_keyslot(slot_id)
        except KeyslotError as ex:
            _print_message_box(str(ex))
            return False
        print(f"Revoked keyslot {slot_id}.")
        return True

    @autofire.method("key-remove", category="keyslots", surfaces="shell", hidden=True)
    def remove_key(self, slot_id: str = None, force: bool = False) -> bool:
        """Remove a keyslot, so whatever it held no longer opens this Luggage.

        An open luggage allows key changes without re-authentication: neither a passphrase nor a key is asked for.

        Without slot_id, every keyslot is listed and the slot_id is asked for (a slot_id
        already names its type unambiguously, so there is no need to pick a type first). All
        the safeguards of a keyslot removal apply (see `revoke_keyslot`): the last remaining
        keyslot can never be removed, removing down to only a session-scoped slot is refused,
        and removing down to no passphrase at all needs a typed confirmation (or force).

        :param slot_id: the slot to remove (see `key list`).
        :param force: skip the confirmation for removing the last passphrase. The typed
          confirmation is needed when this would leave the Luggage without a passphrase - for the one-shot command line, where no prompt is assumed.
        :return: True if the keyslot was removed; False if the command was aborted.
        """
        try:
            slots = self.luggage.list_keyslots()
        except KeyslotError as ex:
            _print_message_box(str(ex))
            return False
        if slot_id:
            full_id = self._resolve_slot_id(slot_id, slots)
            if full_id is None:
                return False
            return self.revoke_keyslot(full_id, force=parse_bool_flag(force))
        if not slots:
            print("There are no keyslots in this Luggage. Nothing was removed.")
            return False
        if len(slots) == 1:
            return self.revoke_keyslot(slots[0]["slot_id"], force=parse_bool_flag(force))
        print(f"There are {len(slots)} keyslots; say which one to remove "
              "(`key remove <slot_id>`):")
        for slot in slots:
            device_note = f"  device {slot['device_id']}" if slot.get("device_id") else ""
            created = slot.get("creation_date") or slot.get("created")
            print(f"  {_short_slot_id(slot['slot_id'])}  {slot.get('type')}{device_note}  created {created}")
        return False

    def trust_hw_key(self, confirm: bool = True, interaction=None, pin: bool = False,
                     fido2_device=None) -> bool:
        """Enroll a FIDO2 hardware security key (e.g. a YubiKey) as another way in.

        Without pin (`key add --fido2-nopin`) opening it is touch-only, no PIN (see README's
        "Hardware key (FIDO2)" section for the accepted risk this implies); refused on a key that
        enforces user verification (alwaysUv). With pin (`--fido2-pin`) opening needs the touch and
        the key's PIN; refused when the key has no PIN set (cryptoluggage never sets one).

        The key's own secret (its cryptoluggage credential's hmac-secret output) derives the
        unlock key internally - nothing about it is stored in the clear, not even that a
        hardware key is enrolled at all. `key remove` removes this Luggage's keyslot without
        touching the credential on the device itself (other Luggages may still need it) -
        `ykman fido credentials delete` is the manual, cross-Luggage-destructive way to
        actually remove it from the key.

        :param confirm: ask the typed TRUST confirmation (False when the caller, `cl create --fido2`, has
          already asked for a stronger one that covers the same warnings).
        :param interaction: share one CliFido2Interaction with the caller, so its touch messages stay consistent.
        :param pin: enroll the touch + PIN kind (userVerification required) instead of touch only.
        :param fido2_device: an already-resolved CTAP device to use instead of enumerating (`cl serve`'s and the tests' seam).
        :return: True if a keyslot was enrolled; False if the command was aborted.
        """
        if not self.luggage.envelope_active:
            print("This is a format_version 1 Luggage, so keyslots (including a FIDO2 one) "
                  "cannot be enrolled on it. Open it once with `cl open --legacy` first.")
            return False
        interaction = interaction or CliFido2Interaction()
        extra = {"device": fido2_device} if fido2_device is not None else {}
        factor = Fido2Factor(interaction=interaction, timeout_ms=DEFAULT_ENROLL_TIMEOUT_MS,
                             uv="required" if pin else "discouraged", **extra)
        try:
            info = factor.info()
        except Fido2NotAvailableError as ex:
            print(str(ex))
            return False
        except KeyslotError as ex:
            _print_message_box(str(ex))
            hint = _fido2_udev_diagnostic()
            if hint:
                print(hint)
            return False
        if factor.os_managed:
            # Used through Windows' own prompts: nothing about the key can be read first (no GET_INFO), so none of the
            # checks of _fido2_enrol_problem can be made; the key answers (or refuses) when it is asked, and its
            # credential is never created.
            print("The key is used through the Windows WebAuthn API: Windows chooses it and asks for the touch and the "
                  "PIN itself. It must already hold cryptoluggage's credential (enrol it once on Linux, or from an "
                  "administrator prompt).")
        else:
            problem = _fido2_enrol_problem(info, pin)
            if problem:
                print(problem)
                return False
        product = factor.product_name or "this security key"
        print(f"Key: {product}, " + ("PIN set." if pin else uv_capability_message(factor.uv_capability())))
        if confirm:
            confirm_text = "TRUST"
            _print_message_box(
                ("Opening will need this key, a touch and its PIN.\n" if pin else
                 "Opening will need only this key and a touch (no PIN).\n"
                 "• Anyone who can touch it while it is plugged in can open this Luggage.\n")
                + "• A lost or reset key disables its slot in every Luggage it was enrolled in, "
                "so keep another way in.",
                style=_BOX_VALUE_STYLE, title="Warning")
            typed = prompt_toolkit.prompt(
                _confirm_prompt(confirm_text))
            if typed != confirm_text:
                print("Typed text did not match. No key was enrolled.")
                return False
        interaction.announce = True
        interaction.phase = "enrol"
        try:
            factor.enroll_or_reuse_credential(self.luggage.params.luggage_id, require_uv_match=True)
            interaction.acknowledge_touch()
            slot_id = self.luggage.enroll_keyslot(factor)
            interaction.acknowledge_touch()
        except KeyslotError as ex:
            _reject_pin_if_needed(interaction, ex)
            print(f"{ex}")
            return False
        print(f"Enrolled keyslot {_short_slot_id(slot_id)}. It can now open this Luggage on its own.")
        return True

    def add_passkey(self, confirm: bool = True, interaction=None, fido2_device=None, touch_only: bool = False) -> bool:
        """Enroll a passkey kept on a ROAMING FIDO2 security key as another way in (`key add --passkey`).

        The credential is a WebAuthn one for the relying party "localhost" and its secret is the WebAuthn PRF output
        (the key's hmac-secret over a per-slot salt), so the same slot also opens in the browser page (`cl gui`, at
        http://localhost:<port>/) with that key. It is separate from the `key add --fido2-*` credential. A passkey held
        by a device or an account (a platform or synced passkey) cannot be created or used from here: add those in `cl gui`.

        :param confirm: ask the typed TRUST confirmation.
        :param interaction: share one CliFido2Interaction with the caller.
        :param fido2_device: an already-resolved CTAP device (the tests' seam).
        :return: True if a keyslot was enrolled; False if the command was aborted.
        """
        from cryptoluggage.passkey_keyslot import PasskeyDeviceFactor
        if not self.luggage.envelope_active:
            print("This is a format_version 1 Luggage, so keyslots (including a passkey) cannot be enrolled on it. "
                  "Open it once with `cl open --legacy` first.")
            return False
        interaction = interaction or CliFido2Interaction()
        extra = {"device": fido2_device} if fido2_device is not None else {}
        device_factor = PasskeyDeviceFactor(interaction=interaction, timeout_ms=DEFAULT_ENROLL_TIMEOUT_MS, **extra)
        try:
            info = device_factor.info()
        except Fido2NotAvailableError as ex:
            print(str(ex))
            return False
        except KeyslotError as ex:
            _print_message_box(str(ex))
            hint = _fido2_udev_diagnostic()
            if hint:
                print(hint)
            print("A passkey held by a device or an account is added from `cl gui` (the Keys tab), not from here.")
            return False
        if "hmac-secret" not in info.extensions:
            print("This device does not support the hmac-secret extension (WebAuthn PRF), which a passkey keyslot "
                  "needs. No keyslot was enrolled.")
            return False
        print(f"Key: {device_factor.product_name or 'this security key'}.")
        if confirm:
            confirm_text = "TRUST"
            _print_message_box(
                "Opening will need this key and a touch (and its PIN, if it has one set).\n"
                "• The slot opens from the command line while the key is plugged in, and in the browser page "
                "(`cl gui`, at http://localhost:<port>/).\n"
                "• A lost or reset key disables its slot, so keep another way in.",
                style=_BOX_VALUE_STYLE, title="Warning")
            typed = prompt_toolkit.prompt(_confirm_prompt(confirm_text))
            if typed != confirm_text:
                print("Typed text did not match. No key was enrolled.")
                return False
        interaction.announce = True
        try:
            factor = device_factor.enrol_credential(touch_only=touch_only)
            interaction.acknowledge_touch()
            try:
                slot_id = self.luggage.enroll_keyslot(factor)
            finally:
                factor.clear()
        except KeyslotError as ex:
            _reject_pin_if_needed(interaction, ex)
            print(f"{ex}")
            return False
        print(f"Enrolled keyslot {_short_slot_id(slot_id)}. It can now open this Luggage on its own.")
        return True

    def add_tpm(self, machine: bool = False, os: bool = False, session: bool = False,
               no_auth: bool = False, confirm: bool = True) -> bool:
        """Enroll this machine's TPM as an additional way to unlock this Luggage.

        Not a command of its own - `key add --tpm-machine|--tpm-os|--tpm-session` (or the guided `key add`) is the
        user-visible front-end, which passes exactly one of these three booleans
        (from its tpm_machine / tpm_os / tpm_session flags) when calling this.

        No password is typed at open time, as long as the TPM (or cryptoluggage-tpmd) is
        reachable. See "TPM keyslot" in the README.

        Choose EXACTLY ONE level:

        machine: bound to the firmware level (PCR 0-3) - lapses on firmware/Secure-Boot-
        setting changes.

        os: bound to the boot chain (PCR 4,7) - lapses on bootloader/Secure Boot
        certificate changes.

        session: not bound to any PCR, but ephemeral - the local auth secret is kept in the
        runtime directory (tmpfs), so the slot stops working at the next reboot by design and
        is never written under your home directory.

        Each level asks for its own typed confirmation.

        :param machine: PCR-bound to the firmware level (PCR 0-3).
        :param os: PCR-bound to the boot chain (PCR 4,7).
        :param session: unbound but ephemeral (tmpfs secret, gone at the next reboot).
        :param no_auth: machine/os only (2026-10-13, "no extra key" opt-in) - PCR match alone
          is the only gate, no local auth-secret file at all. Refused for session.
        :return: True if enrolled; False if aborted (including zero or several levels chosen,
          which enrolls nothing).
        """
        # NB: `os` here is the level flag; the os module is not used in this method.
        chosen = [name for name, on in (("machine", machine), ("os", os), ("session", session))
                  if parse_bool_flag(on)]
        if len(chosen) != 1:
            print("Choose exactly one TPM level: machine (PCR-bound to the firmware), os "
                  "(PCR-bound to the boot chain) or session (unbound, gone at the next "
                  + ("reboot). " if not chosen else "reboot). ")
                  + (f"You gave none." if not chosen else f"You gave {len(chosen)}: "
                                                          f"{', '.join(chosen)}.")
                  + " No keyslot was enrolled.")
            return False
        level = chosen[0]
        require_auth = not parse_bool_flag(no_auth)
        if level == "session":
            return self.trust_machine(bind="none", session=True, require_auth=True, confirm=confirm)
        return self.trust_machine(bind=level, session=False, require_auth=require_auth, confirm=confirm)

    def trust_machine(self, bind: str = "none", session: bool = False,
                      require_auth: bool = True, confirm: bool = True) -> bool:
        """Enroll this machine's TPM (the level-agnostic implementation behind `key add --tpm-*`,
        which only ever asks for machine, os or session).

        :param bind: "none" (works across any update, until the TPM is cleared), "machine"
          (PCR 0-3: lapses on firmware/Secure-Boot-setting changes), or "os" (PCR 4,7: lapses
          on bootloader/Secure Boot certificate changes).
        :param session: if true, the local auth secret is stored in the runtime directory
          (tmpfs) instead of the home directory, so this slot stops working at the next reboot
          by design, and is never written under your home directory.
        :param require_auth: False only for bind="machine"/"os" with session=False
          (2026-10-13, "no extra key" opt-in) - PCR match alone is the only gate; no local
          auth-secret file is written at all. Refused for bind="none" (nothing would gate it)
          and for session=True (nothing actually expires at reboot under PCR alone - see
          Tpm2Factor's own docstring).
        :return: True if enrolled; False if aborted.
        """
        from cryptoluggage.tpm_keyslot import Tpm2Factor, select_backend, BIND_LEVELS

        if not self.luggage.envelope_active:
            print("This Luggage has no envelope (format_version 1) - keyslots (and therefore "
                  "the TPM) are not available on it. Open it once with `cl open --legacy` first.")
            return False
        bind = (bind or "none").strip().lower()
        if bind not in BIND_LEVELS:
            print(f"bind must be one of {sorted(BIND_LEVELS)}, got {bind!r}.")
            return False
        session = parse_bool_flag(session)
        require_auth = parse_bool_flag(require_auth)
        if not require_auth and (bind == "none" or session):
            print("require_auth=False is only valid for bind='machine' or bind='os' with "
                  "session=False. No keyslot was enrolled.")
            return False

        backend = select_backend()
        if backend is None and hostos.is_windows():
            print(f"{hostos.TPM_UNSUPPORTED_ON_WINDOWS} No keyslot was enrolled.")
            return False
        if backend is None:
            print("No TPM access route is available on this machine: neither "
                  "cryptoluggage-tpmd's socket nor direct /dev/tpmrm0 access. Run "
                  "`cl tpm info` for details, or `cl tpm install` to set up the "
                  "broker service. Set CRYPTOLUGGAGE_TPM_BACKEND to override explicitly if you have "
                  "a nonstandard setup.")
            return False
        try:
            hello = backend.hello()
        except Exception as ex:
            print(f"Could not reach the TPM: {ex}")
            return False
        if not hello.get("ok", True):
            print(f"cryptoluggage-tpmd refused: {hello.get('error')} "
                  f"({hello.get('detail', '')})")
            return False
        if not hello.get("tpm_reachable", True):
            print("A TPM access route exists, but the TPM itself did not respond: "
                  f"{hello.get('detail') or '(no detail)'}")
            return False

        factor = Tpm2Factor(bind=bind, session=session, backend=backend,
                           require_auth=require_auth)
        existing = factor.find_matching_slot(self.luggage)
        if existing is not None:
            print(f"This exact TPM configuration (bind={bind!r}, session={session}, "
                  f"require_auth={require_auth}) is already enrolled as keyslot {existing}. "
                  f"Nothing to do.")
            return False

        subject = "This enrols this machine's TPM as a way to open the Luggage."
        if require_auth:
            preamble = (
                "• The master key is sealed in the TPM, together with a local secret kept outside the "
                "Luggage (never copied with it).\n"
                "• Anyone who can run commands as you on this machine opens the Luggage without typing "
                "anything: your screen lock is the only barrier.")
            closing = ("• Losing the local secret, or moving the Luggage to another machine, disables only this "
                       "keyslot; your other keyslots keep working.")
        else:
            preamble = (
                "• The master key is sealed in the TPM with no local secret: the boot state is the only gate.\n"
                "• Anyone who can reach this TPM in that state opens the Luggage without typing anything.")
            closing = ""
        level_texts = {
            "none": ("• Nothing breaks it except clearing the TPM.", "PERMANENT"),
            "session": ("• It stops working at the next reboot, by design.", "REBOOT"),
            "machine": ("• It stops working after a firmware/UEFI update, or after you change a firmware setting "
                        "(boot order, Secure Boot). Kernel, bootloader and OS updates don't affect it.", "MACHINE"),
            "os": ("• It stops working after a bootloader or Secure Boot certificate update. A plain kernel "
                   "update is fine with GRUB.", "OS"),
        }
        level_key = "session" if (session and bind == "none") else bind
        level_text, confirm_text = level_texts[level_key]
        message = subject + "\n" + preamble + "\n" + level_text
        if session and level_key != "session":
            message += "\n• It also stops working at the next reboot (session)."
        if closing:
            message += "\n" + closing
        if confirm and bind != "none":
            drive_warning = boot_media.enrolment_warning()
            if drive_warning:
                message += "\n• " + drive_warning
                confirm_text = boot_media.CONFIRM_WORD
        if confirm:       # `cl create --tpm-*` asks its own, stronger HARDWARE confirmation instead
            _print_message_box(message, style=_BOX_VALUE_STYLE, title="Warning")
            typed = prompt_toolkit.prompt(
                _confirm_prompt(confirm_text))
            if typed != confirm_text:
                print("Typed text did not match. No keyslot was enrolled.")
                return False

        try:
            slot_id = self.luggage.enroll_keyslot(factor)
        except KeyslotError as ex:
            _print_message_box(str(ex))
            return False
        no_auth_suffix = "" if require_auth else ", no local secret file at all"
        print(f"Enrolled TPM keyslot {_short_slot_id(slot_id)} (bind={bind}, session={session}"
              f"{no_auth_suffix}). It can now open this Luggage on its own.")
        return True

    @autofire.method("tpm-install", category="keyslots", surfaces="shell", hidden=True)
    def tpm_install(self, print_only: bool = False) -> bool:
        """Install cryptoluggage-tpmd, the TPM access-broker system service (asks for sudo).

        The small system service lets an unprivileged account use a TPM keyslot without
        holding raw access to the TPM (see "TPM keyslot" in the README). Prints the exact root install script, then asks for a typed confirmation
        before running it via sudo; nothing on this machine changes without that confirmation.
        Pass print_only=true to just print the script (also what a non-Debian/non-systemd
        system gets automatically).

        :return: True if the script was printed/run successfully; False otherwise.
        """
        return self._run_tpm_service_command(_cli_tpm_install, parse_bool_flag(print_only))

    @autofire.method("tpm-uninstall", category="keyslots", surfaces="shell", hidden=True)
    def tpm_uninstall(self, print_only: bool = False) -> bool:
        """Remove cryptoluggage-tpmd, the TPM access-broker system service.

        Touches no users, groups, or enrolled keyslots - TPM keyslots simply stop working
        until it is reinstalled; passphrase and FIDO2 keyslots are unaffected. Same print-then-typed-confirmation flow as `tpm install`.

        :return: True if the script was printed/run successfully; False otherwise.
        """
        return self._run_tpm_service_command(_cli_tpm_uninstall, parse_bool_flag(print_only))

    @staticmethod
    def _run_tpm_service_command(command, print_only: bool) -> bool:
        # The shared CLI helpers report through sys.exit; inside the interactive shell that
        # must end the command, not the whole session.
        try:
            command(print_only=print_only)
        except SystemExit as ex:
            return ex.code in (None, 0)
        return True

    @autofire.method("tray-install", category="keyslots", surfaces="shell", hidden=True)
    def tray_install(self, print_only: bool = False) -> bool:
        """Run `cl gui` with its tray icon from login on, as a systemd user service (never sudo).

        Sets up the GUI first (in the terminal) if it is not set up, or checks that the existing setup opens; then
        writes, enables and starts the unit. On any failure it undoes what it did. Pass print_only=true to only
        show what would be written and run.

        :return: True if it succeeded (or was only printed); False otherwise.
        """
        from cryptoluggage import tray_service
        return tray_service.install(print_only=parse_bool_flag(print_only)) == 0

    @autofire.method("tray-uninstall", category="keyslots", surfaces="shell", hidden=True)
    def tray_uninstall(self, print_only: bool = False) -> bool:
        """Stop, disable and remove the user service that `tray install` made; the GUI's setup is kept.

        :return: True if it succeeded (or was only printed); False otherwise.
        """
        from cryptoluggage import tray_service
        return tray_service.uninstall(print_only=parse_bool_flag(print_only)) == 0

    @autofire.method("tpm-info", category="keyslots", surfaces="shell", hidden=True)
    def tpm_status(self):
        """Report which TPM access route this machine currently has (read-only).

        Shows the route (daemon/direct/none) and basic broker/chip diagnostics. Needs no
        root and no luggage, and is useful right after a failed automatic TPM unlock."""
        print(_tpm_status_report())

    @autofire.method("sign", category="signing", surfaces="shell")
    def sign_data(self, file: str, signature: str, force: bool = False):
        """Sign a file's contents with this Luggage's ML-DSA-87 identity (format_version 2
        only - luggage_id itself is the verification public key).

        The message is the file's bytes. Stateless - see README. The resulting record (JSON) is
        written to the signature file; an existing one is refused unless `force` is given.

        :param file: path of the file to sign.
        :param signature: path of the signature record to write.
        :param force: overwrite the signature file if it exists.
        :return: False (and a message) if this Luggage is not format_version 2 or the
          signature file cannot be written; True on success.
        """
        message = self._read_file_bytes(file)
        if message is None:
            return False
        signature_path = os.path.expanduser(signature)
        if os.path.exists(signature_path) and not parse_bool_flag(force):
            print(f"{signature!r} already exists. Use --force to overwrite it.")
            return False
        try:
            record = self.luggage.sign_identity(message)
        except InvalidLuggageParamsError as ex:
            print(str(ex))
            return False
        try:
            # without force, created exclusively (see secret export)
            flags = (os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0)
                     | (os.O_TRUNC if parse_bool_flag(force) else os.O_EXCL))
            with os.fdopen(os.open(signature_path, flags, 0o666), "w") as f:
                json.dump(record, f, indent=2)
                f.write("\n")
        except FileExistsError:
            print(f"{signature!r} already exists. Use --force to overwrite it.")
            return False
        except OSError as ex:
            print(f"Cannot write {signature!r}: {ex.strerror or ex}.")
            return False
        print(f"Signature written to {signature!r}.")
        return True

    @staticmethod
    def _open_to_read(path, mode: str):
        """open() for a file `sign` or `verify` reads (links followed). Only a regular file: it is opened without
        blocking and looked at before anything is read, because opening a FIFO otherwise waits for a writer, for ever
        if none comes. A directory is left to open(), which says so itself.

        :raises OSError: NotRegularFileError for a FIFO, a device and the like, else what open() raises."""
        def opener(name, flags):
            descriptor = os.open(name, flags | getattr(os, "O_NONBLOCK", 0))
            kind = os.fstat(descriptor).st_mode
            if not (stat.S_ISREG(kind) or stat.S_ISDIR(kind)):
                os.close(descriptor)
                raise NotRegularFileError(name)
            return descriptor
        return open(os.path.expanduser(path), mode, opener=opener)

    @staticmethod
    def _read_file_bytes(path):
        try:
            with Main._open_to_read(path, "rb") as f:
                return f.read()
        except OSError as ex:
            print(f"Cannot read {path!r}: {ex.strerror or ex}.")
            return None

    @staticmethod
    def _read_record(path):
        try:
            with Main._open_to_read(path, "r") as f:
                record = json.load(f)
        except OSError as ex:
            print(f"Cannot read {path!r}: {ex.strerror or ex}.")
            return None
        except ValueError as ex:
            print(f"{path!r} is not a JSON signature record: {ex}.")
            return None
        if not isinstance(record, dict):
            print(f"{path!r} is not a signature record (a JSON object was expected).")
            return None
        return record

    @autofire.method("sign-verify", category="signing", surfaces="shell", hidden=True)
    def verify_identity(self, file: str, signature: str):
        """Verify an identity signature (from Luggage.sign_identity()) against THIS
        session's own open Luggage identity (self.luggage.params.luggage_id) - no
        passphrase needed for the key lookup itself (this session is already open).

        Unlike the one-shot CLI form (`cl sign verify`, meant for a separate, low-trust
        verifier process with no Luggage of its own), there is no --luggage-path/
        --public-key/--public-key-file override here: a session already has exactly one
        identity, so there is nothing to choose between.

        :param file: path of the file that was signed.
        :param signature: path of the signature record (JSON).
        :return: True for a valid signature; False for an invalid one, unreadable input, or
          a Luggage with no ML-DSA-87 identity at all (not format_version 2).
        """
        message = self._read_file_bytes(file)
        record = self._read_record(signature)
        if message is None or record is None:
            return False
        luggage_id = self.luggage.params.luggage_id
        if not luggage_id or len(luggage_id) != 5184:
            print("This Luggage has no ML-DSA-87 identity to verify against (not "
                  "format_version 2).")
            return False
        if cryptoluggage.verify_identity_signature(luggage_id, message, record):
            print("Valid signature.")
            return True
        print("INVALID signature.")
        return False

    @autofire.method("quit", "exit", category="luggage", surfaces="shell")
    def exit_luggage(self):
        """Close the current Luggage and exit."""
        # Explicit, rather than relying on Luggage.__del__ firing once every reference (this
        # Main included) goes out of scope: self.fire holds bound methods of self (registered
        # via autofire.method/expose - see __init__), which is a reference cycle back to this
        # Main and its Luggage - relying on refcounting alone would defer the actual close()/
        # file-unlock to the next cyclic GC pass instead of running it deterministically here,
        # same reasoning as SecretsDict/EncryptedFS's weakref back-references to Luggage.
        self._close_and_exit("Bye")

    def _close_and_exit(self, message: str) -> None:
        self.luggage.close()
        print(message)
        sys.exit(0)

    @autofire.method("help", category="luggage", surfaces="shell")
    def help(self, command: str = None, subcommand: str = None, subsubcommand: str = None,
             verbose: bool = False):
        """Show the command groups and their purpose.

        `help -v` expands every group with all its subcommands. `help <group>` (e.g.
        `help key`) shows just that group; `help <group> <subcommand>` (e.g. `help key
        add tpm`) or `help <command>` (e.g. `help scat`) shows one command's full detail.
        Typing a group's name alone (`key`), or `<group> -h`, shows the group too.

        :param verbose: expand every group with all its subcommands and summaries.
        """
        words = [w for w in (command, subcommand, subsubcommand) if w]
        _print_help(surface="shell", words=words, verbose=parse_bool_flag(verbose), fire=self.fire)

    def dispatch_tokens(self, tokens):
        """Run one prompt line already split into tokens: resolves the command groups
        (`key add --tpm-machine`, `secret ls`, ...) and the kept top-level names alike, binds
        `--flags`, and dispatches. Raises autofire.UnknownCommandError / ArgumentError, or
        cli_groups.GroupError for a bad group subcommand; the prompt loop reports them."""
        if not tokens:
            raise autofire.UnknownCommandError("")
        resolution = cli_groups.resolve(tokens, "shell")
        if resolution.kind == "error":
            raise cli_groups.GroupError(resolution.message)
        if resolution.kind == "section":
            _print_help(surface="shell", words=[resolution.group.name], fire=self.fire,
                       via_help=False)
            return None
        name, args = resolution.command, resolution.args
        cmd = next((c for c in self.fire.commands(surface="shell") if name in c.names), None)
        if cmd is None or (resolution.kind == "toplevel" and cli_groups.is_hidden(cmd)):
            raise autofire.UnknownCommandError(name)
        if any(a in cli_groups.HELP_FLAGS for a in args):
            words = ([resolution.group.name] + list(resolution.sub.path)
                     if resolution.kind == "command" else [name])
            _print_help(surface="shell", words=words, fire=self.fire, via_help=False)
            return None
        expanded = self._dispatch_expanding(cmd, args)
        if expanded is not NotImplemented:
            return expanded
        flags = [a for a in args if a == "--purge"]             # may follow a name with spaces
        words = [a for a in args if a != "--purge"]
        if name in _TRAILING_TOKENS_REJOIN and len(words) > 1 and not any(
                a.startswith("--") for a in words):
            # Accept spaces in secret names unquoted (e.g. `scat my secret`) - autofire
            # itself doesn't support variadic args, so the trailing tokens are rejoined
            # into one here rather than in each command's own body.
            args = [" ".join(words), *flags]
        return cmd.func(**cli_groups.bind_arguments(cmd, args))

    # --- several arguments and wildcards at the prompt ---------------------------------------------

    def _virtual_paths(self) -> list:
        """Every stored path (folders end in "/"), for wildcards and completion."""
        paths = []
        for node in self.luggage.encrypted_fs.root.get_descendents(get_files=True, get_dirs=True):
            if node.parent is None:
                continue
            paths.append(node.path + ("/" if hasattr(node, "children") else ""))
        return sorted(paths)

    def _expand_virtual(self, pattern: str) -> list:
        """The stored paths a bash-like pattern matches (`*` and `?` never cross a "/"); a pattern
        with no wildcard is returned as it is (the command reports a missing path itself)."""
        if not _GLOB_CHARS.search(pattern):
            return [pattern]
        regex = _glob_regex(pattern.rstrip("/"))
        return [path for path in self._virtual_paths() if regex.match(path.rstrip("/"))]

    def _dispatch_expanding(self, cmd, args):
        """Several arguments and wildcards for the commands that read the luggage or write to disk:
        `cat`/`icat`/`scat`/`qr` take any number of names or patterns (`cat /docs/*.txt`), `ecp
        /a /b /c dst/` extracts several into a folder, `icp a b c /dst/` imports several (disk wildcards
        are expanded too). NotImplemented = not one of those, or the ordinary one-argument form."""
        names = set(cmd.names)
        head, options = _split_options(args)
        if names & {"qr"} and len(head) > 1:                # `qr <name> [prefix]`: only the name can be a pattern
            head, options = head[:1], head[1:] + options
        if names & {"icat"} and len(head) > 1 and head[-1].isdigit():     # `icat <path>... [width]`
            head, options = head[:-1], ["--width", head[-1], *options]
        if names & {"scat", "qr"}:
            if not any(_GLOB_CHARS.search(a) for a in head):
                return NotImplemented               # the ordinary form (a name with spaces, an index)
            targets = []
            for token in head:
                if _GLOB_CHARS.search(token):
                    matches = sorted(n for n in self.luggage.secrets.keys() if fnmatch.fnmatchcase(n, token))
                    if not matches:
                        print(f"No secret matches {token!r}.")
                        return False
                    targets.extend(matches)
                else:
                    targets.append(token)
            for target in targets:
                if len(targets) > 1:
                    print(f"# {target}")
                cmd.func(**cli_groups.bind_arguments(cmd, [target, *options]))
            return None
        if names & {"cat", "icat"}:
            if not head or (len(head) == 1 and not _GLOB_CHARS.search(head[0])):
                return NotImplemented
            paths = []
            for token in head:
                matches = self._expand_virtual(token)
                if not matches:
                    print(f"No stored path matches {token!r}.")
                    return False
                paths.extend(matches)
            for path in paths:
                cmd.func(**cli_groups.bind_arguments(cmd, [path, *options]))
            return None
        if names & {"ecp", "icp"}:
            force_words = [a for a in head if a.lower() in ("force", "true")]
            positional = [a for a in head if a not in force_words] if len(head) > 2 else list(head)
            if len(positional) < 2:
                return NotImplemented
            extra = ["--force"] if force_words and len(head) > 2 else []
            *sources, destination = positional
            had_wildcard = any(_GLOB_CHARS.search(token) for token in sources)
            if "ecp" in names:
                sources = [path for token in sources for path in self._expand_virtual(token)]
            else:
                sources = [path for token in sources
                           for path in (sorted(glob.glob(os.path.expanduser(token)))
                                        if _GLOB_CHARS.search(token) else [token])]
            if not sources:
                print("Nothing matches the given patterns.")
                return False
            if len(positional) == 2 and len(sources) == 1 and not had_wildcard:
                return NotImplemented               # the ordinary `ecp src dst` / `icp src dst`
            if "ecp" in names:
                destination = os.path.expanduser(destination)
                os.makedirs(destination, exist_ok=True)
                for source in sources:
                    leaf = posixpath.basename(source.rstrip("/")) or "root"
                    cmd.func(**cli_groups.bind_arguments(
                        cmd, [source, os.path.join(destination, leaf), *extra, *options]))
            else:
                for source in sources:
                    leaf = os.path.basename(os.path.expanduser(source).rstrip("/"))
                    cmd.func(**cli_groups.bind_arguments(
                        cmd, [source, posixpath.join(destination.rstrip("/") or "/", leaf), *options]))
            return None
        return NotImplemented

    def parse_secret_name_or_index(self, param):
        """Return a secret's name contained in the luggage.
        If it denotes an existing file name, that name is returned.
        If it doesn't and it is an integer, the name of the secret at that
        position is returned. Otherwise, a SecretNotFoundError exception is raised.
        """
        if not param in self.luggage.secrets:
            try:
                param = tuple(self.luggage.secrets.keys())[int(param)]
            except (ValueError, KeyError, IndexError):
                raise SecretNotFoundError(param)
        return param


def _connected_fido2_keys() -> list:
    """[(index, name, path)] of the connected FIDO2 keys, in the order `--fido2-device INDEX`
    counts them (0-based). Raises Fido2NotAvailableError-like errors as RuntimeError text."""
    from cryptoluggage.fido2_keyslot import _require_fido2
    _require_fido2()
    from fido2.hid import CtapHidDevice
    keys = []
    for index, device in enumerate(CtapHidDevice.list_devices()):
        descriptor = getattr(device, "descriptor", None)
        keys.append((index, getattr(descriptor, "product_name", None) or "FIDO2 key",
                     str(getattr(descriptor, "path", "") or "")))
    return keys


def _fido2_device_source_for_index(index):
    """A Fido2Factor device_source that returns only the INDEX-th enumerated device (0-based)
    - the --fido2-device escape hatch for "more than one key connected". None (the default,
    no --fido2-device given) means ordinary enumeration/refusal (see Fido2Factor._resolve_device)."""
    if index is None:
        return None

    def source():
        from cryptoluggage.fido2_keyslot import _require_fido2
        _require_fido2()
        from fido2.hid import CtapHidDevice
        devices = list(CtapHidDevice.list_devices())
        if not 0 <= index < len(devices):
            return []
        return [devices[index]]

    return source


def _say_fido2_skipped(path, reason: str) -> None:
    """The Luggage has a FIDO2 keyslot but no usable key was found: say so in one line (as the
    TPM attempt does) instead of silently going to the passphrase prompt."""
    print(f"FIDO2 security key: {reason.rstrip('.')}{_fallback_suffix(path)}")


def _try_fido2_open(expanded_path, legacy, no_fido2, force_fido2, accept_rollback=False,
                    fido2_device_index=None, interaction=None, update_rollback_detector=True):
    """The FIDO2 gates and attempt (ROADMAP.md's `cl open` integration), tried BEFORE the
    ordinary passphrase prompt.

    :param force_fido2: from `--fido2` - an explicit ask, so gates that would otherwise just
      silently fall through to the passphrase prompt instead print why and exit(-1); also
      passed to Fido2Factor as allow_low_pin_retries (bypasses the PIN-retry-budget gate).
    :return: an opened Luggage, or None to fall through to the ordinary passphrase prompt
      (gate 0/1/2/3 not met, or the device didn't accept - never for LuggageInUseError/
      LuggageIntegrityError/PossibleRollbackDetected/FileNotFoundError/
      InvalidLuggageParamsError, which propagate to the caller's own handlers exactly as
      they do for the passphrase attempt).
    """
    if no_fido2 or os.environ.get("CRYPTOLUGGAGE_NO_FIDO2"):
        return None
    if not (cryptoluggage.Luggage.fido2_keyslots_present(expanded_path)
            or cryptoluggage.Luggage.public_passkeys(expanded_path)):  # gate 1 (FIDO2-shaped or passkey slots)
        return None
    interaction = interaction or CliFido2Interaction()
    factor = Fido2Factor(interaction=interaction, allow_low_pin_retries=force_fido2, race=True,
                         device_source=_fido2_device_source_for_index(fido2_device_index))
    try:
        factor.info()  # gate 2 (device enumeration/refusal lives in Fido2Factor itself)
    except Fido2NotAvailableError as ex:
        if force_fido2:
            print(str(ex))
            sys.exit(-1)
        _say_fido2_skipped(expanded_path, str(ex))
        return None
    except KeyslotError as ex:
        if force_fido2:
            print(str(ex))
            hint = _fido2_udev_diagnostic()
            if hint:
                print(hint)
            sys.exit(-1)
        _say_fido2_skipped(expanded_path, str(ex))
        hint = _fido2_udev_diagnostic()
        if hint:
            print(hint)
        return None
    if factor.os_managed and not force_fido2:
        # Windows' own prompt would pop up for every luggage with a hardware-key slot, whether or not a key is plugged in
        # (nothing can be listed to tell).
        _say_fido2_skipped(expanded_path, "on Windows the key is used through Windows' own prompt, so it is tried only "
                                          "with --fido2")
        return None
    if not force_fido2:
        try:
            retries = factor.pin_retries()
        except KeyslotError:
            retries = None
        if retries is not None:
            count, power_cycle_state = retries
            if count <= 2:
                print(f"This security key has only {count} PIN attempt(s) left before it "
                      f"locks - skipping the automatic FIDO2 attempt. Use the passphrase, "
                      f"or 'cl open --fido2' if you are sure.")
                return None
            if power_cycle_state:
                print("This security key needs to be unplugged and reinserted before "
                      "another PIN attempt - skipping the automatic FIDO2 attempt.")
                return None
    working = _Working("Trying the FIDO2 security key...")
    working.start()
    try:
        # The very device object gates 2/3 just checked is handed over (fido2_device=),
        # never a second enumeration: a key plugged in or swapped between the gates and
        # this open could otherwise resolve to a different device than the one whose
        # PIN-retry budget was just read - and the multi-device refusal would then rest on
        # a re-check rather than on the check the user saw.
        luggage = cryptoluggage.Luggage(
            path=expanded_path, passphrase=None, legacy=legacy, try_fido2=True,
            try_tpm=False, fido2_interaction=interaction, accept_rollback=accept_rollback,
            fido2_device=factor.device(), update_rollback_detector=update_rollback_detector)
        working.unlocked()
        return luggage
    except cryptoluggage.BadPasswordOrCorruptedException as ex:
        _reject_pin_if_needed(interaction, ex)
        working.finish(f"Error ({ex}){_fallback_suffix(expanded_path)}")
        return None
    except KeyboardInterrupt:
        working.finish("Cancelled" + _fallback_suffix(expanded_path))
        return None
    except BaseException:
        # Anything else (rollback, luggage in use, ...) is reported by the caller's own
        # handlers; finish this status line first so their message starts on a fresh line.
        working.finish("Error")
        raise


def _tpm_status_report() -> str:
    """Read-only, no root. Shared by `cl tpm info` (CLI) and Main.tpm_status (shell)."""
    from cryptoluggage.tpm_keyslot import select_backend, DaemonBackend, DirectBackend
    from cryptoluggage.tpmd import protocol, units

    lines = []
    backend = select_backend()
    if backend is None:
        if hostos.is_windows():
            lines.append(f"TPM support: UNAVAILABLE - {hostos.TPM_UNSUPPORTED_ON_WINDOWS}")
        elif os.environ.get("CRYPTOLUGGAGE_NO_TPM") == "1":
            lines.append("TPM support: disabled (CRYPTOLUGGAGE_NO_TPM=1).")
        elif os.path.exists(protocol.SOCKET_PATH):
            lines.append(
                f"TPM support: UNAVAILABLE - a socket exists at {protocol.SOCKET_PATH} but is "
                "not accepting connections. If you just ran `cl tpm install`, log out and "
                f"back in (or run: newgrp {units.CLIENT_GROUP}) and try again. Otherwise: "
                "systemctl status cryptoluggage-tpmd.socket")
        elif os.path.exists("/etc/systemd/system/cryptoluggage-tpmd.socket"):
            lines.append(
                "TPM support: UNAVAILABLE - the systemd unit files exist but the socket is "
                "not present; the service may be failing to start. Try: systemctl status "
                "cryptoluggage-tpmd.socket / systemctl restart cryptoluggage-tpmd.socket")
        else:
            lines.append(
                "TPM support: UNAVAILABLE - not installed, and no direct /dev/tpmrm0 access. "
                "Run `cl tpm install` to set up the broker service.")
        return "\n".join(lines)

    kind = "daemon (cryptoluggage-tpmd)" if isinstance(backend, DaemonBackend) else "direct device access"
    try:
        hello = backend.hello()
    except Exception as ex:
        return f"TPM support: backend={kind} reachable, but hello() failed: {ex}"
    lines.append(f"TPM support: backend={kind}")
    if not hello.get("ok", True):
        lines.append(f"  Daemon error: {hello.get('error')} ({hello.get('detail', '')})")
        return "\n".join(lines)
    lines.append(f"  TPM reachable: {hello.get('tpm_reachable')}")
    lines.append(f"  Parameter encryption: {hello.get('param_encryption')}")
    detail = hello.get("detail")
    if not hello.get("tpm_reachable") and detail:
        lines.append(f"  Why not: {detail}")
    if "tpm2_tools_version" in hello or hello.get("tools_missing"):
        version = hello.get("tpm2_tools_version", "unknown")
        if hello.get("tools_missing"):
            version = "not installed (sudo apt install tpm2-tools)"
        elif version == "unknown" and not hello.get("tpm_reachable"):
            version = "unknown (the daemon could not run them)"
        lines.append(f"  tpm2-tools version: {version}")
    if "daemon_version" in hello:
        lines.append(f"  Daemon version: {hello.get('daemon_version')}")
    # The broker runs its own root-owned copy of the code, from whenever `cl tpm install` was last run. An empty or
    # missing hash is an install from before the units carried one.
    if isinstance(backend, DaemonBackend) and hello.get("payload_sha256") != units.payload_sha256():
        lines.append("  Installed broker differs from this cryptoluggage version: run `cl tpm install` again.")
    return "\n".join(lines)


def _cli_tpm_install(print_only: bool, uninstall: bool = False) -> None:
    """CLI-only (ROADMAP.md): installing a system service from inside an unlocked Luggage
    session is the wrong place for a consequential, privilege-escalating action."""
    if hostos.is_windows():
        print(hostos.TPM_UNSUPPORTED_ON_WINDOWS)
        sys.exit(-1)
    if uninstall:
        _cli_tpm_uninstall(print_only=print_only)
        return
    from cryptoluggage.tpmd import units
    try:
        user = units.invoking_username()
        group = units.device_group_name()
    except units.UnitsError as ex:
        print(f"Cannot generate the install script: {ex}")
        sys.exit(-1)
    missing_tools = units.tpm_tools_missing()
    tools_argv = units.tools_install_command() if missing_tools else None
    script = units.build_install_script(user, group, tools_install_argv=tools_argv)
    if print_only:
        print(script)
        return
    unsupported = _installer_unsupported_reason(group)
    if unsupported is not None:
        # ROADMAP.md: on an unrecognized system the installer refuses to auto-run and prints
        # the script for manual review/adaptation instead - never a half-applied root script
        # that stops at a missing `systemd-sysusers` after the payload is already installed.
        print(f"Refusing to run the installer automatically on this system: {unsupported}\n"
              "Debian/systemd is the only auto-install target for now. The generated script "
              "follows for manual review/adaptation (same as --print-only):\n")
        print(script)
        sys.exit(-1)
    _print_message_box(
        "This will install cryptoluggage-tpmd, a small system service, so this account can "
        "use a TPM keyslot without holding raw access to the TPM itself. It will:\n"
        f"• Create the service files under {units.INSTALL_DIR}, "
        "/etc/systemd/system/, and /etc/sysusers.d/.\n"
        f"• Create system user {units.DAEMON_USER!r}, and ONLY it joins the tss group - "
        "the daemon's only privilege beyond being a normal service.\n"
        f"• Add YOUR user ({user!r}) to the {units.CLIENT_GROUP!r} group, NOT tss, so you "
        "can reach the service's socket.\n"
        "• Enable and start the service via systemd.\n"
        "• It is fully reversible: `cl tpm uninstall` removes the service but touches no "
        "users, groups, or enrolled TPM keyslots (they simply stop working until "
        "reinstalled); your passphrase (and any hardware-key keyslot) is unaffected.",
        style=_BOX_VALUE_STYLE, title="Warning")
    if missing_tools and tools_argv:
        print(f"The tpm2-tools programs are not installed; the script first runs: {shlex.join(tools_argv)}")
    elif missing_tools:
        print("The tpm2-tools programs are not installed and this distribution or package manager is "
              "not recognised: install the tpm2-tools package for your distribution first, then run "
              "this again. (Nothing was guessed.)")
        sys.exit(-1)
    script_hash = hashlib.sha256((script + "\n").encode("utf-8")).hexdigest()       # (not inside the f-string: Python < 3.12 forbids a backslash there)
    print(f"The install script is {len(script.splitlines())} lines (mostly the service's own Python source) "
          f"and runs via sudo.\nSHA-256 {script_hash}\n"
          "Read exactly what will run with `cl tpm install --print-only`; piping it to `sha256sum` gives the "
          "same hash.\n")
    typed = prompt_toolkit.prompt(
        _confirm_prompt(units.INSTALL_CONFIRM_TEXT))
    if typed != units.INSTALL_CONFIRM_TEXT:
        print("Typed text did not match. Nothing was installed.")
        sys.exit(-1)
    bootstrap_argv = units.build_root_bootstrap(script)
    result = subprocess.run(bootstrap_argv, input=script.encode("utf-8"))
    sys.exit(result.returncode)


def _installer_unsupported_reason(device_group: str) -> "str | None":
    """None when this looks like the supported Debian/systemd target; otherwise a one-line
    reason (no systemd-sysusers/systemctl, systemd not the running init, /dev/tpmrm0 owned by
    an unexpected group), per ROADMAP.md's "detects the mismatch and refuses to auto-run"."""
    for tool in ("systemd-sysusers", "systemctl"):
        if shutil.which(tool) is None:
            return f"`{tool}` not found (no systemd?)."
    if not os.path.isdir("/run/systemd/system"):
        return "systemd is not the running init (/run/systemd/system absent)."
    if device_group != "tss":
        return f"/dev/tpmrm0 is owned by group {device_group!r}, not the expected 'tss'."
    return None


def _cli_tpm_uninstall(print_only: bool) -> None:
    if hostos.is_windows():
        print(hostos.TPM_UNSUPPORTED_ON_WINDOWS)
        sys.exit(-1)
    from cryptoluggage.tpmd import units
    script = units.build_uninstall_script()
    if print_only:
        print(script)
        return
    _print_message_box(
        "This removes the cryptoluggage-tpmd service and its systemd/sysusers files.\n"
        "• It does NOT remove any user, group, or enrolled TPM keyslot; they simply stop "
        "working until reinstalled.\n"
        "• Your passphrase (and any hardware-key keyslot) is unaffected.",
        style=_BOX_VALUE_STYLE, title="Warning")
    print("--- uninstall script ---")
    print(script)
    print("--- end of script ---\n")
    confirm_text = "REMOVE"
    typed = prompt_toolkit.prompt(_confirm_prompt(confirm_text))
    if typed != confirm_text:
        print("Typed text did not match. Nothing was uninstalled.")
        sys.exit(-1)
    bootstrap_argv = units.build_root_bootstrap(script)
    result = subprocess.run(bootstrap_argv, input=script.encode("utf-8"))
    sys.exit(result.returncode)


class _HardwareCreateFailed(Exception):
    pass


def _remove_failed_creation(path: str, luggage_id: "str | None") -> str:
    """Delete the half-made Luggage a failed hardware-only (or passkey-only) creation made at `path`, and its sqlite
    side files, best effort. `luggage_id` is the new file's; None when create_new did not succeed, which leaves nothing
    behind. Only that file goes: not what else is at `path` (it was there before, or has been put there since), not a
    link, and never "<path>.bak", which this version does not write and versions up to 4.0.0 wrote as the user's backup.

    :return: a sentence that says what became of the new file."""
    if luggage_id is None:
        return "No file was created."
    try:
        ours = stat.S_ISREG(os.lstat(path).st_mode) and public_luggage_id(path) == luggage_id
    except FileNotFoundError:
        return "There is no new file left."
    except Exception:
        ours = False
    if not ours:
        return (f"What is at {path} now was left as it is: it could not be shown to be the file this creation made "
                f"(was it replaced meanwhile?).")
    problems = []
    for suffix in ("-journal", "-wal", "-shm", ""):
        try:
            os.remove(path + suffix)
        except FileNotFoundError:
            pass
        except OSError as ex:
            problems.append(f"Could not delete {path + suffix}: {ex}. Delete it by hand.")
    return " ".join(problems) or "The new file was deleted."


def _create_hardware_only_luggage(create_path: str, keyslot: str, mode: "str | None",
                                  no_auth: bool, warning: str = None, created_ids: list = None):
    """`cl create <path> --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os`: a Luggage whose
    ONLY keyslot is a hardware one (for "fido", mode is "nopin" or "pin").

    The library always creates the first keyslot as a passphrase one, so: create with a random
    throw-away passphrase (never shown or stored), enroll the hardware keyslot through the very
    same Main.trust_hw_key / Main.add_tpm the interactive `key add` uses (their typed
    confirmations and touch/PIN interaction included), reopen the file with ONLY that factor to
    prove it works, and only then revoke the throw-away passphrase slot. Any failure at any step
    deletes the new file and exits non-zero, so no unopenable or half-made file is left behind.

    :param warning: shown instead of the box about a Luggage's data (the GUI's own setup says what is at stake there).
    :param created_ids: gets the new file's luggage_id as soon as there is one.
    :return: the Luggage, opened through the hardware factor, with exactly one keyslot.
    """
    if keyslot not in ("fido", "tpm"):
        print(f"Only a FIDO2 key or the TPM can be the sole keyslot, got {keyslot!r}.")
        sys.exit(-1)
    if keyslot == "fido":
        if no_auth:
            print("--no-auth only applies to the TPM keyslot.")
            sys.exit(-1)
        if mode not in ("nopin", "pin"):
            print("A FIDO2 keyslot needs --fido2-nopin (touch only) or --fido2-pin (touch + the key's PIN).")
            sys.exit(-1)
    else:
        mode = (mode or "").strip().lower()
        if mode == "session":
            print("Refusing a session-only TPM slot: it stops working at the next reboot, "
                  "which would make this Luggage unopenable. Use --tpm-machine or --tpm-os.")
            sys.exit(-1)
        if mode not in ("machine", "os"):
            print("The TPM keyslot needs exactly one of --tpm-machine (bound to the firmware, "
                  "PCR 0-3) or --tpm-os (bound to the boot chain, PCR 4,7).")
            sys.exit(-1)
    what = "this security key" if keyslot == "fido" else "this machine's TPM"
    lapse = ("a lost or reset key" if keyslot == "fido" else
             "a TPM reset or a firmware change" if mode == "machine" else
             "a TPM reset or a boot-chain (bootloader/Secure Boot) change")
    access = (("anyone who can touch the plugged-in key can open it (no PIN)" if mode == "nopin" else
               "anyone with the plugged-in key and its PIN can open it")
              if keyslot == "fido" else
              "anyone who can run commands as you on this machine can open it, unattended")
    box = warning or (f"NO passphrase: only {what} will open this Luggage.\n"
                      f"• {access[0].upper() + access[1:]}.\n"
                      f"• {lapse[0].upper() + lapse[1:]} means the data is gone for good.")
    confirm_text = "HARDWARE"
    if keyslot != "fido":       # --tpm-machine and --tpm-os: both bound to the PCRs
        drive_warning = boot_media.enrolment_warning()
        if drive_warning:
            box += "\n• " + drive_warning
            confirm_text = boot_media.CONFIRM_WORD
    _print_message_box(box, style="", title="Warning")
    if keyslot == "fido":
        pass            # the touch is the confirmation: nothing is created until the key is touched (Ctrl-C to back out)
    else:
        typed = prompt_toolkit.prompt(_confirm_prompt(confirm_text))
        if typed != confirm_text:
            print("Typed text did not match. Nothing was created.")
            sys.exit(-1)

    throwaway = bytearray(secrets.token_urlsafe(32).encode("ascii"))
    luggage = new_id = None
    witnessed = []      # the new file's id, known before the file exists (an interruption can come at any point)
    try:
        try:
            with _witness_new_luggage_ids(witnessed):
                luggage = cryptoluggage.Luggage.create_new(path=create_path, passphrase=throwaway)
        except FileExistsError as ex:
            print(str(ex))
            sys.exit(-1)
        new_id = luggage.params.luggage_id
        if created_ids is not None:
            created_ids.append(new_id)
        passphrase_slot = luggage.list_keyslots()[0]["slot_id"]
        main = Main(luggage=luggage)
        touch_interaction = CliFido2Interaction()      # one object for the whole flow
        if keyslot == "fido":
            enrolled = main.trust_hw_key(confirm=False, interaction=touch_interaction, pin=(mode == "pin"))
        else:
            enrolled = main.add_tpm(machine=(mode == "machine"), os=(mode == "os"),
                                    no_auth=no_auth, confirm=False)
        if not enrolled:
            raise _HardwareCreateFailed("the hardware keyslot was not enrolled")
        wanted_type = "fido2" if keyslot == "fido" else "tpm2"
        new_slots = [slot for slot in luggage.list_keyslots()
                     if slot["slot_id"] != passphrase_slot]
        if len(new_slots) != 1 or new_slots[0].get("type") != wanted_type:
            raise _HardwareCreateFailed("the enrolled keyslot is not the expected one")
        new_slot_id = new_slots[0]["slot_id"]
        luggage.close()
        luggage = None

        print("Verifying that it opens the Luggage on its own...")
        try:
            if keyslot == "fido":
                touch_interaction.phase = "verify"
                try:
                    luggage = _try_fido2_open(create_path, legacy=False, no_fido2=False,
                                              force_fido2=True, interaction=touch_interaction)
                    touch_interaction.acknowledge_touch()
                except SystemExit:
                    luggage = None
            else:
                luggage = cryptoluggage.Luggage(
                    path=create_path, passphrase=None, try_tpm=True, try_fido2=False)
        except Exception as ex:
            raise _HardwareCreateFailed(f"reopening with only the new keyslot failed: {ex}")
        if luggage is None:
            raise _HardwareCreateFailed("reopening with only the new keyslot failed")
        if luggage.params.luggage_id != new_id:
            raise _HardwareCreateFailed("another file has taken the new one's place")
        if getattr(luggage, "_unlocked_slot_id", new_slot_id) != new_slot_id:
            raise _HardwareCreateFailed("the Luggage was not opened by the new keyslot")

        # Only now, with the hardware factor proven, the throw-away passphrase goes. The
        # LOSE / NOPASS confirmations of `key remove` are replaced by the HARDWARE word typed
        # above (the session-only refusal is covered at the top).
        luggage.revoke_keyslot(passphrase_slot)
        remaining = luggage.list_keyslots()
        if len(remaining) != 1 or remaining[0].get("type") != wanted_type:
            raise _HardwareCreateFailed("the final keyslot list is not exactly one hardware slot")
        result, luggage = luggage, None
        return result
    except (Exception, KeyboardInterrupt, EOFError) as ex:
        if luggage is not None:
            try:
                luggage.close()
            except Exception:
                pass
        if new_id is None and witnessed:        # interrupted before the new Luggage was in our hands
            new_id = witnessed[-1]
            if created_ids is not None:
                created_ids.append(new_id)
        outcome = _remove_failed_creation(create_path, new_id)
        reason = str(ex) if isinstance(ex, _HardwareCreateFailed) else (
            f"{type(ex).__name__}: {ex}" if str(ex) else type(ex).__name__)
        print(f"Hardware-only Luggage NOT created ({reason}). {outcome}")
        sys.exit(-1)
    finally:
        zero_bytearray(throwaway)


def _old_format_kind(path: str) -> "str | None":
    """"pickle" for a pre-3.1.0 file (parameters still pickled), "v1" for format_version 1, else
    None (current format, or not a readable Luggage - the normal open reports that)."""
    try:
        info = cryptoluggage.Luggage.inspect(path)
    except FileNotFoundError:
        return None
    if info.get("format_version") == 1:
        return "v1"
    if "format_version" not in info and "params_error" in info and "legacy" in info["params_error"].lower():
        return "pickle"
    return None


def _confirm_old_format_upgrade(luggage_path: str, kind: str) -> None:
    """The typed confirmation for `cl open --legacy` on an old-format file; exits if it does not match."""
    confirm_text = "UPGRADE"
    what = ("a pre-3.1.0 file (parameters are read with a restricted unpickler: only do this with a file "
            "you trust)" if kind == "pickle" else "format_version 1")
    _print_message_box(
        f"{luggage_path} is {what}. Opening it with --legacy upgrades it to the current format.\n"
        "• cryptoluggage does NOT create a backup copy: copy the file yourself first if you want one.\n"
        "• The change cannot be reversed: older versions will not open it afterwards.",
        style=_BOX_VALUE_STYLE, title="Warning")
    typed = prompt_toolkit.prompt(_confirm_prompt(confirm_text))
    if typed != confirm_text:
        print("Typed text did not match. Nothing was changed.")
        sys.exit(-1)


def _upgrade_opened_luggage(luggage, passphrase) -> None:
    """Finish `cl open --legacy`: a format_version 1 Luggage opened with its passphrase becomes
    the current format (one database transaction), then is compacted."""
    if luggage.params.format_version != 1:
        return
    try:
        luggage.upgrade_format(passphrase)
    except (cryptoluggage.BadPasswordOrCorruptedException, InvalidLuggageParamsError) as ex:
        print(f"Cannot upgrade: {ex}. Nothing was changed.")
        luggage.close()
        sys.exit(-1)
    luggage.compact(force=True)
    print(f"Luggage upgraded to format_version {luggage.params.format_version}.")


def _open_luggage_or_exit(luggage_path, legacy=False, no_fido2=False, force_fido2=False,
                          fido2_device_index=None, no_tpm=False, update_rollback_detector=True):
    """Shared by the open command and the one-shot luggage commands: tries an enrolled TPM keyslot,
    then an enrolled FIDO2 keyslot, automatically (unless disabled), falls back to prompting
    for the passphrase, opens the Luggage, and handles the rollback typed-confirmation flow
    identically everywhere it can come up - factored out so the one-shot commands do not have to
    duplicate (or drift from) open's own handling of it.

    The TPM attempt sits INSIDE the same outer try/except this function already uses for the
    passphrase attempt (ROADMAP.md's exception-boundary fix): only
    cryptoluggage.BadPasswordOrCorruptedException from the TPM attempt is caught locally (it
    falls through to the ordinary passphrase prompt); LuggageInUseError/LuggageIntegrityError/
    PossibleRollbackDetected/FileNotFoundError/InvalidLuggageParamsError raised by the TPM
    attempt reach the SAME handlers below that already handle them for the passphrase attempt,
    rather than crashing this function outright for an ordinary format_version 1/missing/
    already-open Luggage.

    :return: the opened Luggage. Never returns on failure - every failure mode prints a
      message and calls sys.exit(-1) (or raises SystemExit via a declined confirmation)
      instead.
    """
    expanded_path = os.path.expanduser(luggage_path)
    old_format = _old_format_kind(expanded_path)
    if old_format and not legacy:
        print(f"{luggage_path} uses an old format. Open it with `cl open --legacy {luggage_path}` to upgrade "
              "it (one way, and cryptoluggage creates no backup).")
        sys.exit(-1)
    if old_format:
        _confirm_old_format_upgrade(luggage_path, old_format)
    elif legacy:
        print("--legacy is not needed: this Luggage is already in the current format.")
    legacy = old_format == "pickle"          # the library flag: only for the pickled parameters
    no_tpm = no_tpm or os.environ.get("CRYPTOLUGGAGE_NO_TPM") == "1"
    # Luggage.tpm_keyslots_present is a read-only, no-lock, no-passphrase peek: a v1/missing/
    # corrupt file never reaches a TPM attempt, so behavior for those is exactly as before.
    try_tpm_first = not no_tpm and cryptoluggage.Luggage.tpm_keyslots_present(expanded_path)

    passphrase = None
    tpm_reason = None  # why the automatic TPM attempt failed, shown again if the passphrase fails too
    automatic_kind = None  # which automatic attempt (if any) was in flight, for the rollback retry
    try:
        luggage = None
        if try_tpm_first:
            working = _Working("Trying the TPM...")
            working.start()
            automatic_kind = "tpm"
            try:
                luggage = cryptoluggage.Luggage(
                    path=expanded_path, passphrase=None, legacy=legacy, try_tpm=True,
                    try_fido2=False, update_rollback_detector=update_rollback_detector)
                working.unlocked()
            except cryptoluggage.BadPasswordOrCorruptedException as ex:
                # One line naming the reason (the factor's own last_error, carried on the
                # exception as factor_detail - never a raw traceback or raw tpm2-tools stderr).
                tpm_reason = getattr(ex, "tpm_failure_reason", None)
                reason = (f"TPM: {tpm_reason}" if tpm_reason
                          else getattr(ex, "factor_detail", None))
                working.finish("Error"
                               + (f" ({reason})" if reason else "")
                               + _fallback_suffix(expanded_path))
            except BaseException:
                # Anything else (rollback, luggage in use, ...) is reported by the handlers
                # below; finish this status line first so their message starts on a fresh line.
                working.finish("Error")
                raise
        if luggage is None:
            automatic_kind = "fido2"
            luggage = _try_fido2_open(expanded_path, legacy=legacy, no_fido2=no_fido2,
                                      force_fido2=force_fido2,
                                      fido2_device_index=fido2_device_index,
                                      update_rollback_detector=update_rollback_detector)
        if luggage is not None:
            return luggage
        automatic_kind = None
        public_counts = cryptoluggage.Luggage.public_keyslot_counts(expanded_path)
        if public_counts is not None and "passphrase" not in public_counts:
            # A hardware-only Luggage (`cl create --fido2 | --tpm-machine | --tpm-os`): there is no passphrase to
            # fall back to, so prompting for one could only fail after the user typed it.
            kinds = " or ".join(sorted("a FIDO2 security key" if k == "fido2"
                                       else "this machine's TPM" if k == "tpm2"
                                       else "a passkey (from the command line only one on a roaming security key; "
                                            "otherwise use `cl gui`)" if k == "passkey" else k
                                       for k in public_counts))
            _print_message_box(
                f"This Luggage has no passphrase: it opens only with {kinds}, and that did not work.\n"
                + (f"TPM: {tpm_reason}\n" if tpm_reason else "") +
                "• Check that the key is plugged in (or the TPM reachable, and the firmware/boot chain "
                "unchanged for a machine/os slot).\n"
                "• Check that --no-fido2, --no-tpm, CRYPTOLUGGAGE_NO_FIDO2 and CRYPTOLUGGAGE_NO_TPM are "
                "not set.",
                style=_BOX_VALUE_STYLE, title=f"Cannot open {luggage_path}")
            sys.exit(-1)
        try:
            passphrase = getpass_bytes("Passphrase: ")
        except KeyboardInterrupt:
            print()
            sys.exit(-1)
        with _Working("Unlocking with the passphrase...") as working:
            luggage = cryptoluggage.Luggage(
                path=expanded_path,
                passphrase=passphrase,
                legacy=legacy,
                try_fido2=False,
                try_tpm=False,
                update_rollback_detector=update_rollback_detector,
                # The upgrade below replaces pickled parameters itself, so that a refused one has written nothing.
                _rewrite_legacy_params=not old_format)
            working.unlocked()
        if old_format:
            _upgrade_opened_luggage(luggage, passphrase)
    except cryptoluggage.BadPasswordOrCorruptedException:
        print(f"Cannot open {luggage_path}. Is the password OK?"
              + (f" (TPM: {tpm_reason})" if tpm_reason else ""))
        sys.exit(-1)
    except cryptoluggage.PossibleRollbackDetected as ex:
        print(str(ex))
        if not update_rollback_detector:      # a read-only check never accepts a new baseline
            sys.exit(-1)
        print()
        confirm_text = "ACCEPT"
        typed = prompt_toolkit.prompt(
            "If you are sure this is intentional (e.g. you restored an old backup on "
            "purpose), type exactly the following to proceed anyway - this becomes the "
            f"new locally-trusted baseline:\n{confirm_text}\n> ")
        if typed != confirm_text:
            print("Typed text did not match. Refusing to open.")
            sys.exit(-1)
        try:
            if passphrase is not None:
                luggage = cryptoluggage.Luggage(
                    path=expanded_path,
                    passphrase=passphrase,
                    legacy=legacy,
                    try_fido2=False,
                    try_tpm=False,
                    accept_rollback=True)
            elif automatic_kind == "tpm":
                # The rollback was detected on the TPM attempt itself - retry the same way,
                # now that the confirmation above has been given.
                luggage = cryptoluggage.Luggage(
                    path=expanded_path, passphrase=None, legacy=legacy, try_tpm=True,
                    try_fido2=False, accept_rollback=True)
            else:
                # The rollback was detected on the FIDO2 attempt itself - retry the same way,
                # now that the confirmation above has been given.
                luggage = _try_fido2_open(expanded_path, legacy=legacy, no_fido2=no_fido2,
                                          force_fido2=force_fido2, accept_rollback=True,
                                          fido2_device_index=fido2_device_index)
                if luggage is None:
                    print(f"Cannot open {luggage_path}.")
                    sys.exit(-1)
        except cryptoluggage.BadPasswordOrCorruptedException:
            print(f"Cannot open {luggage_path}. Is the password OK?")
            sys.exit(-1)
    except cryptoluggage.LuggageInUseError:
        print(f"Luggage at {luggage_path!r} seems to be already open. "
              f"Close any other cryptoluggage instances using it and try again.")
        sys.exit(-1)
    except FileNotFoundError as ex:
        if os.path.exists(expanded_path):       # something else is missing: say what, not that the Luggage is
            print(f"Cannot open {luggage_path!r}: a file needed to open it is missing ({ex.filename or ex}).")
        else:
            print(f"Luggage file {luggage_path!r} does not exist. "
                  f"Use the 'create' command to create a new one.")
        sys.exit(-1)
    except (InvalidLuggageParamsError, cryptoluggage.LuggageIntegrityError) as ex:
        print(f"Cannot open {luggage_path!r}: {ex}")
        sys.exit(-1)
    finally:
        if passphrase is not None:
            zero_bytearray(passphrase)
    return luggage


# Shared by the interactive shell's per-session registry (Main.__init__'s self.fire) and the
# top-level CLI's module-level registry (cli_fire below), so both surfaces group commands the
# same way.
_CATEGORIES = [
    ("secrets", "Secrets", 1),
    ("files", "Files", 2),
    ("luggage", "Luggage management", 3),
    ("keyslots", "Keyslots", 4),
    ("signing", "Signing", 5),
]


def _register_categories(fire: autofire.AutoFire) -> None:
    for name, title, order in _CATEGORIES:
        fire.category(name, title=title, order=order)


# These commands used to take *args specifically to allow spaces in a secret name without
# shell-quoting (e.g. `scat my secret`); autofire doesn't support variadic params, so the
# interactive prompt loop rejoins any trailing tokens into one string itself before dispatch -
# see the loop in __main__().
_TRAILING_TOKENS_REJOIN = frozenset({"scat", "sprint", "sset", "srm", "rmsecret"})

_GLOB_CHARS = re.compile(r"[*?\[]")


def _glob_regex(pattern: str):
    """A bash-like pattern as a regex: `*` and `?` stop at "/", `[abc]` / `[!abc]` are sets."""
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[" and pattern.find("]", i + 2) != -1:
            j = pattern.find("]", i + 2)
            body = pattern[i + 1:j]
            if body[:1] in ("!", "^"):
                body = "^" + body[1:]
            out.append("[" + body.replace("\\", "\\\\") + "]")
            i = j
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out) + r"\Z")


def _split_options(args) -> tuple:
    """(the leading positional words, the rest from the first `--option` on)."""
    for index, token in enumerate(args):
        if token.startswith("--"):
            return list(args[:index]), list(args[index:])
    return list(args), []


# What the prompt's Tab completes after a command's name: per command, the kind of each argument by
# position (the last kind repeats). "secret" = a secret name, "vpath" = a stored path, "disk" = a path
# on disk; "a+b" offers both.
_COMPLETION_ARGS = {
    "scat": ("secret",), "qr": ("secret",), "sset": ("secret",), "srm": ("secret",), "smv": ("secret", None),
    "cat": ("vpath",), "icat": ("vpath",), "frm": ("vpath",), "mv": ("vpath",),
    "ecp": ("vpath+disk",), "icp": ("disk+vpath",),
}


def _current_word(text: str) -> tuple:
    """(start index, the word being typed) at the end of text, with quotes honoured."""
    quote, start = "", 0
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char.isspace():
            start = index + 1
    return start, text[start:]


class _PromptCompleter(prompt_toolkit.completion.Completer):
    """Tab at the prompt: command and group names, subcommands, then secret names, stored paths and
    disk paths according to the command (see _COMPLETION_ARGS)."""

    def __init__(self, main):
        self._main = main

    def _command_words(self) -> list:
        words = {n for cmd in self._main.fire.commands(surface="shell")
                 if not cli_groups.is_hidden(cmd) for n in cmd.names}
        words |= {g.name for g in cli_groups.GROUPS}
        return sorted(words)

    def get_completions(self, document, complete_event):
        text = document.text_before_cursor
        start, raw = _current_word(text)
        quote = raw[:1] if raw[:1] in ("'", '"') else ""
        word = raw[len(quote):]
        try:
            done = hostos.split_command_line(text[:start])
        except ValueError:
            return
        if raw.startswith("-"):
            return
        candidates = None
        if not done or done == ["help"]:
            candidates = self._command_words()
        elif len(done) == 1 and done[0] in cli_groups.GROUP_BY_NAME:
            candidates = sorted({s.path[0] for s in cli_groups.GROUP_BY_NAME[done[0]].subs if s.path})
        else:
            resolution = cli_groups.resolve(done, "shell")
            if resolution.kind not in ("command", "toplevel"):
                return
            cmd = next((c for c in self._main.fire.commands(surface="shell")
                        if resolution.command in c.names), None)
            kinds = next((v for n, v in _COMPLETION_ARGS.items() if cmd is not None and n in cmd.names), None)
            if kinds is None:
                return
            position = len([a for a in resolution.args if not a.startswith("--")])
            kind = kinds[position] if position < len(kinds) else kinds[-1]
            if kind is None:
                return
            candidates = []
            if "secret" in kind:
                candidates += list(self._main.luggage.secrets.keys())
            if "vpath" in kind:
                candidates += self._main._virtual_paths()
            if "disk" in kind:
                completer = prompt_toolkit.completion.PathCompleter(expanduser=True)
                for completion in completer.get_completions(
                        prompt_toolkit.document.Document(word), complete_event):
                    yield completion
        for candidate in candidates or ():
            if candidate.lower().startswith(word.lower()) and candidate != word:
                yield prompt_toolkit.completion.Completion(
                    candidate if quote else shlex.quote(candidate), start_position=-len(raw),
                    display=candidate)


def _split_docstring_params(detail: str) -> tuple:
    """Split a docstring's detail text into (free text, [(param name, description)]), so the
    `:param x: ...` lines become rows of the help card instead of running text; `:return:`
    lines are dropped (they describe the Python return value, not the command)."""
    text_lines = []
    params = []
    current = None
    for line in detail.splitlines():
        stripped = line.strip()
        match = re.match(r":param (\w+):\s*(.*)", stripped)
        if match:
            current = [match.group(1), match.group(2)]
            params.append(current)
        elif stripped.startswith(":return"):
            current = ["", ""]  # swallowed: continuation lines are dropped too
        elif current is not None and stripped and line.startswith(" "):
            current[1] += " " + stripped
        else:
            current = None
            text_lines.append(line)
    params = [(name.replace("_", "-") if False else name, text) for name, text in params if name]
    return "\n".join(text_lines).strip(), params


# Short descriptions of the standard parameter names, used for a command's card when its
# docstring has no `:param` line for that name (the docstring text always wins). Every
# parameter of every registered command must have one way or the other (tested).
_PARAM_DESCRIPTIONS = {
    "luggage_path": "the .lug file (Luggage) to work on.",
    "secret_key": "name or index of the secret.",
    "secret": "name or index of the secret.",
    "new_name": "the new name; an existing secret is never overwritten.",
    "virtual_path": "path of the file or directory inside the Luggage.",
    "source_path": "path inside the Luggage of the file or directory to move.",
    "target_path": "path inside the Luggage to move it into.",
    "output_path": "path on disk to write to.",
    "disk_path": "path on disk of the file or directory to import.",
    "disk_file": "path on disk of the file to attach.",
    "csv_path": "path on disk of the CSV file.",
    "dest_path": "path on disk of the new file to write.",
    "file": "path on disk of the file.",
    "signature": "path on disk of the signature record.",
    "output_file": "path on disk to write to.",
    "filter": "only show entries containing this text.",
    "prefix": "text a line must start with to be used (default: pass:).",
    "kdf": "key derivation function (default: the strongest).",
    "force": "skip the confirmation.",
    "replace": "replace what is already there instead of refusing.",
    "name": "name to give it.",
    "type": "type to give it.",
    "width": "maximum width, in terminal cells (columns).",
    "length": "number of characters.",
    "alphabet_type": "which characters to use: full, alpha or safe.",
    "slot_id": "id of the keyslot (see `key list`).",
    "lazy": "only if the automatic thresholds are already met.",
    "identify": "also say which keyslot a connected FIDO2 key opens.",
    "password": "a passphrase keyslot.",
    "fido2_nopin": "a FIDO2 security key that opens with a touch only.",
    "fido2_pin": "a FIDO2 security key that opens with a touch and its PIN.",
    "passkey": "a passkey on a roaming security key (also opens in the web interface).",
    "tpm_machine": "a TPM key bound to the firmware.",
    "tpm_os": "a TPM key bound to the boot chain.",
    "tpm_session": "a TPM key that works until the next reboot.",
    "no_auth": "seal with PCR alone, without a local auth-secret file.",
    "quiet": "skip the PyPI lookup for the latest released versions.",
    "print_only": "print the script and do nothing else.",
    "verbose": "expand every group with all its subcommands.",
    "command": "a command group or command to show.",
    "subcommand": "a subcommand of that group.",
    "subsubcommand": "a command under that subcommand (e.g. `help key add tpm`).",
}

def _first_sentence(text: str) -> str:
    """The first sentence of a description, on one line: a card is a quick reference, the long
    text stays in the docstrings and the online manual."""
    text = " ".join((text or "").split())
    match = re.search(r"(?<!e\.g)(?<!i\.e)[.!?](?=\s+[A-Z('`])", text)
    return text[:match.end()] if match else text


def _arg_label(name: str, usage: str, required: bool, surface: str) -> str:
    """A card's label for one parameter, spelled the way its usage line spells it: `--width` for
    an option, `<name>` for a positional, `[name]` for an optional positional."""
    flag = f"--{_kebab(name)}"
    if re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", usage):
        return flag
    if f"[{name}]" in usage:
        return f"[{name}]"
    if required:
        return f"<{name}>"
    return flag if surface == "cli" else f"[{name}]"


def _command_arg_rows(cmd: "autofire.Command", surface: str, doc_rows: list,
                      with_resource: bool, usage: str = "") -> list:
    """(label, description) for every argument AND option of cmd, labelled as its usage line
    writes it (see _arg_label). The description is the docstring `:param` text when there is
    one, else the standard text for that parameter name (cut to one sentence by
    _print_command_help_box). Docstring entries naming no parameter are kept at the end."""
    docs = dict(doc_rows)
    params = (tuple(cmd.resource_params) if with_resource else ()) + tuple(cmd.params)
    rows = []
    for p in params:
        label = _arg_label(p.name, usage, p.required, surface)
        rows.append((label, docs.pop(p.name, None) or _PARAM_DESCRIPTIONS.get(p.name, "")))
    rows.extend(docs.items())
    return rows


def _capitalized(text: str) -> str:
    return text[:1].upper() + text[1:]


def _print_command_help_box(usage: str, summary: str, arg_rows: list) -> None:
    """One command's `-h`/`--help`/`help <command>` card, boxed like cl info: titled with the
    command's real syntax (`Syntax: cl create <luggage_path> [--fido2-nopin | ...]`), then a
    one-line Summary, then one row per argument and option - each group only
    when it has content, separated by a blank row. A quick reference: every text is cut to its
    first sentence (the full descriptions are in the online manual). Shared by the
    cli_fire-driven and Main-registered commands (see _print_autofire_command_help) and the
    hand-written ones (open/create/info/tpm ... - see _print_argparse_command_help)."""
    groups = [[_box_text_row(_first_sentence(summary))]] if summary else []
    if arg_rows:
        styles = _mandatory_styles(usage)
        mandatory, options = [], []
        for label, text in arg_rows:
            text = _capitalized(_first_sentence(text))
            if label in styles:
                mandatory.append(([(styles[label], label)], text))
            elif label.startswith("-"):
                options.append(([(_OPTION_LABEL_STYLE, label)], text))
            else:
                mandatory.append((label, text))
        groups.append(mandatory + ([_BOX_BLANK_ROW] if mandatory and options else []) + options)
    rows = []
    for index, group_rows in enumerate(groups):
        if index > 0:
            rows.append(_BOX_BLANK_ROW)
        rows.extend(group_rows)
    # subheader=None: unlike the group/overview screens (a literal list of commands under a
    # "Commands:"/"Subcommands:" sub-header), a single command's card has no such list.
    _print_box([(f"Syntax: {' '.join(usage.split())}", rows, None)], label_style=_TABLE_HEADER_STYLE)


def _argparse_usage(parser: argparse.ArgumentParser) -> str:
    """The argument words of a hand-written command, from its parser: `<name>` / `[name]` for
    positionals, `[--flag]` / `[--flag VALUE]` for options, and the options of one mutually
    exclusive group as one `[--a | --b]`."""
    def option(action):
        flag = action.option_strings[-1]
        return flag if action.nargs == 0 else f"{flag} {action.metavar or action.dest.upper()}"
    group_of = {}
    for group in parser._mutually_exclusive_groups:
        for action in group._group_actions:
            group_of[action] = group
    bits, seen = [], set()
    for action in parser._actions:
        if action.help == argparse.SUPPRESS or "-h" in action.option_strings:
            continue
        if not action.option_strings:
            bits.append(f"[{action.dest}]" if action.nargs == "?" else f"<{action.dest}>")
            continue
        group = group_of.get(action)
        if group is None:
            bits.append(f"[{option(action)}]")
        elif id(group) not in seen:
            seen.add(id(group))
            members = [option(a) for a in group._group_actions if a.help != argparse.SUPPRESS]
            bits.append(f"[{' | '.join(members)}]")
    return " ".join(bits)


def _print_argparse_command_help(parser: argparse.ArgumentParser, title: str = None,
                                 summary: str = None, usage_words: str = None) -> None:
    """--help for a hand-written subcommand (open/create/info/tpm ...), sourced directly
    from its own argparse parser - positional/optional names and each flag's help= text - so
    there is exactly one place each flag's description lives, not a separate copy to keep in
    sync. title replaces the parser's own name (an internal one for the grouped commands);
    summary (default: parser.description) is the Summary row; usage_words (default: derived
    from the parser) the argument words of the syntax - when given, only the arguments it
    names get a row."""
    words = usage_words if usage_words is not None else _argparse_usage(parser)
    tokens = set(re.findall(r"[\w-]+", words))
    arg_rows = []
    for action in parser._actions:
        if action.help == argparse.SUPPRESS or "-h" in action.option_strings:
            continue
        if action.option_strings:
            if usage_words is None or tokens & set(action.option_strings):
                arg_rows.append(("/".join(action.option_strings), action.help or ""))
        elif usage_words is None or action.dest in tokens:
            label = f"[{action.dest}]" if action.nargs == "?" else f"<{action.dest}>"
            arg_rows.append((label, action.help or _PARAM_DESCRIPTIONS.get(action.dest, "")))
    usage = f"{title or parser.prog} {words}".strip()
    _print_command_help_box(usage, summary or parser.description or "", arg_rows)


def _kebab(name: str) -> str:
    return name.replace("_", "-")


def _params_usage(cmd: "autofire.Command", surface: str) -> str:
    """The argument words of a command's usage line, for the given surface: on the prompt
    every argument is positional (`[force]`), on the command line the optional ones are
    flags (`[--force]`)."""
    bits = []
    for p in cmd.params:
        if p.required:
            bits.append(f"<{p.name}>")
        elif surface == "cli":
            bits.append(f"[--{_kebab(p.name)}]")
        else:
            bits.append(f"[{p.name}]")
    return " ".join(bits)


def _print_autofire_command_help(cmd: "autofire.Command", prefix: str = "",
                                 title: str = None, usage: str = None,
                                 summary: str = None) -> None:
    """Card-style help for one autofire Command, built from its own summary/params.
    prefix is "cl " on the command line (where a one-shot command also takes the luggage
    path first) and "" inside the prompt, where you just type the bare name. summary
    (default: the docstring's) is the Summary row."""
    surface = "cli" if prefix else "shell"
    if usage is None:
        head = [f"<{p.name}>" for p in cmd.resource_params if p.required]
        usage = f"{prefix}{cmd.name} " + " ".join(head + [_params_usage(cmd, surface)])
    usage = usage.strip()
    doc_summary, full_detail = _summary_and_detail(cmd)
    _, doc_rows = _split_docstring_params(full_detail)
    arg_rows = _command_arg_rows(cmd, surface, doc_rows, with_resource="<luggage_path>" in usage,
                                 usage=usage)
    _print_command_help_box(usage, summary or doc_summary, arg_rows)


def _handwritten_usage_words(sub: "cli_groups.Sub | None") -> "str | None":
    """A hand-written command's argument words: its Sub's usage_cli override, or None (derive
    them from its parser) when there is none or it only says `[options]`."""
    if sub is None or sub.usage_cli is None or "[options]" in sub.usage_cli:
        return None
    return sub.usage_cli


def _sub_for_command(name: str, surface: str) -> "cli_groups.Sub | None":
    """The group subcommand a top-level command name runs (`scat` -> `secret cat`), if any."""
    for group in cli_groups.GROUPS:
        for sub in group.subs:
            if (surface == "cli" and not sub.cli) or (surface == "shell" and not sub.shell):
                continue
            command = (sub.cli_command or sub.command) if surface == "cli" else sub.command
            if command == name:
                return sub
    return None


def _summary_and_detail(cmd: "autofire.Command") -> tuple:
    """(summary, detail) for a command's help card. autofire itself takes only the FIRST LINE
    of a docstring as the summary, so a docstring whose first sentence wraps onto a second line
    had its summary cut mid-sentence and the rest pushed into the detail; here the summary is
    the whole first paragraph (up to a blank line or the first `:param`/`:return` line) joined
    into one line. Commands without a docstring keep autofire's own split."""
    doc = getattr(getattr(cmd, "func", None), "__doc__", None)
    if not doc:
        return cmd.summary, cmd.detail
    lines = inspect.cleandoc(doc).splitlines()
    end = 0
    while end < len(lines) and lines[end].strip() and not lines[end].lstrip().startswith(":"):
        end += 1
    summary = " ".join(line.strip() for line in lines[:end])
    return (summary or cmd.summary), "\n".join(lines[end:]).strip()


def _find_command(fire: autofire.AutoFire, name: str, surface: str):
    return next((c for c in fire.commands(surface=surface) if name in c.names), None)


# --- the group tree, rendered -----------------------------------------------------------------

# One-line summaries of the top-level commands cli_fire does not register (hand-written
# argparse subparsers, or handled before argparse).
_CLI_HANDWRITTEN_TOPLEVEL = {
    "open": "Open a Luggage (interactive prompt)",
    "create": "Create a new Luggage",
    "info": "Inspect a Luggage or this machine, without opening it",
    "help": "Show help about commands and groups",
}

# The four commands actually needed to get going, in the order a new user meets them - create
# a Luggage, open one again, check on one (or the machine) without opening it, ask for more.
_MAIN_COMMANDS_ORDER = ("create", "open", "info", "help")

# The everyday command groups shown on the welcome screen (the others are one `cl help` away).
_MAIN_GROUPS_ORDER = ("secret", "file", "sign", "verify")


def _main_rows() -> list:
    """The everyday commands and groups: what the bare `cl` screen and `cl help` list, in three
    blocks separated by a blank row: create/open/info, the groups, then tpm and help, and the web
    interface (`cl gui`) in a block of its own."""
    groups = {group.name: group for group in cli_groups.GROUPS}
    first = [(name, _CLI_HANDWRITTEN_TOPLEVEL[name]) for name in _MAIN_COMMANDS_ORDER if name != "help"]
    middle = [(name, groups[name].purpose[0].upper() + groups[name].purpose[1:])
              for name in _MAIN_GROUPS_ORDER]
    last = [("tpm", groups["tpm"].purpose[0].upper() + groups["tpm"].purpose[1:]),
            ("help", _CLI_HANDWRITTEN_TOPLEVEL["help"])]
    interface = [("gui", "Open the web interface in your browser"), ("tray", "Run it in the background, with a tray icon")]
    return ([_box_header_row("Luggages")] + first + [_BOX_BLANK_ROW, _box_header_row("Secrets and files")]
            + middle + [_BOX_BLANK_ROW, _box_header_row("System")] + last
            + [_BOX_BLANK_ROW, _box_header_row("Interface")] + interface)


def _logo_above_box(width: int) -> None:
    """The help screens' header: the wordmark centred over the box below it, then a blank row."""
    _print_logo(padlock=False, width=width)
    print(flush=True)


def _print_cli_welcome(error: str = None) -> None:
    """The top-level "there's nothing to run here" screen: the logo, then a small box - titled
    with the syntax itself, not a separate line above it - naming the four commands that are
    actually needed to get going. Shown for a bare `cl`, an unrecognized command, or a bad
    group/subcommand.

    :param error: the specific reason, if any (None for a bare `cl`) - an "Error:" line under the box.
    """
    global _BOX_PRELUDE
    _BOX_PRELUDE = _logo_above_box
    _print_box([("Syntax: cl <command>", _main_rows(), "")], label_style=_TABLE_HEADER_STYLE)
    if error is not None:
        print(flush=True)
        _print_error_line(error)


def _sub_usage(sub: "cli_groups.Sub", cmd, surface: str) -> str:
    override = sub.usage_cli if surface == "cli" else sub.usage_shell
    if override is not None:
        return override
    return _params_usage(cmd, surface) if cmd is not None else ""


def _sub_command(sub: "cli_groups.Sub", fire: autofire.AutoFire, surface: str):
    name = (sub.cli_command or sub.command) if surface == "cli" else sub.command
    return _find_command(fire, name, surface)


def _group_section(group: "cli_groups.Group", fire: autofire.AutoFire, surface: str,
                   via_help: bool = True, full: bool = False) -> tuple:
    """A group's section of the help. By default a reference card: one row per subcommand - the words to type,
    then every mandatory argument (<luggage_path> included on the command line, no options) - and a one-line summary; `-h` on a
    subcommand shows its full syntax and options. With full=True, every row is the complete,
    copy-paste-ready command line."""
    rows = []
    for sub in group.subs:
        if (surface == "shell" and not sub.shell) or (surface == "cli" and not sub.cli):
            continue
        usage = _sub_usage(sub, _sub_command(sub, fire, surface), surface)
        subcommand = " ".join(sub.path)
        if not full:
            # Every mandatory argument, <luggage_path> included on the command line (unless the
            # subcommand takes no luggage); optional [...] groups are left to the card.
            mandatory = re.sub(r"\[[^\[\]]*\]", "", usage or "")
            needed = re.findall(r"<[^<>]+>", mandatory)
            if (surface == "cli" and not sub.machine_level and "<luggage_path>" not in needed
                    and "luggage_path" not in (usage or "")):
                needed.insert(0, "<luggage_path>")
            # Rows are relative to the card's "cl <group>" syntax; the group's own command (`cl
            # sign <luggage> <file>`) has no subcommand word, so its row starts at its arguments.
            label = [(_BOX_LABEL_STYLE, subcommand)]
            for position, word in enumerate(needed):       # the 1st, 2nd, 3rd argument in their colours
                label.append((_ARG_STYLES[position] if position < len(_ARG_STYLES)
                              else _BOX_LABEL_PLAIN_STYLE,
                              (" " if subcommand or position else "") + word))
            if surface == "cli" and re.match(r"\s*\[luggage_path\]", usage or ""):
                # `cl info [<luggage>]`: the luggage is optional there (none = the System info box).
                label.append((_OPTION_LABEL_STYLE, (" " if subcommand or needed else "") + "[<luggage_path>]"))
            rows.append((label, sub.summary))
            continue
        # Full: the row is the actual, complete command line - "cl <group> " ahead of the subcommand words -
        # so it can be typed or pasted verbatim; <luggage_path> goes right after the subcommand words, ahead of
        # that subcommand's own arguments (the prompt never shows it, nor "cl", nor the group name), unless the
        # sub's own usage already names it. Only the subcommand word(s) are bold.
        path_word = (["<luggage_path>"] if surface == "cli" and not sub.machine_level
                     and "luggage_path" not in (usage or "") else [])
        row_prefix = f"cl {group.name} " if surface == "cli" else ""
        after_words = [*path_word] + ([usage] if usage else [])
        after = ((" " if subcommand else "") + " ".join(after_words)) if after_words else ""
        label = [(_BOX_LABEL_PLAIN_STYLE, row_prefix),
                 (_BOX_LABEL_STYLE, subcommand),
                 (_BOX_LABEL_PLAIN_STYLE, after)]
        summary = sub.summary
        extra = [x for x in sub.top_level if x not in [group.name, *sub.path]]
        if extra:
            summary += f" (= {', '.join(extra)})"
        if sub.aliases:
            summary += f" (short: {', '.join(sub.aliases)})"
        rows.append((label, summary))
    prefix = "cl " if surface == "cli" else ""
    # "cl help <group> <subcommand>" only when this screen was actually reached via the `help` command; reached
    # via a bare group name or a trailing `-h`, the syntax that matches how the user got here is
    # "<group> <subcommand>" - never show "help" they did not type.
    title = f"Syntax: {prefix}{group.name} <subcommand>"
    heading = "Subcommands:"
    return (title, rows, heading)


def _top_level_shortcuts(fire: autofire.AutoFire, surface: str) -> list:
    rows = []
    names = [tuple(n.split("/")) for n in (["open", "create", "info", "help"] if surface == "cli"
                                          else [])]
    summaries = {}
    for cmd in fire.commands(surface=surface):
        if not cli_groups.is_hidden(cmd):
            names.append(cmd.names)
            summaries[cmd.names] = cmd.summary
    for group_names in names:
        equivalent = next((e for e in map(_top_level_group_equivalent, group_names) if e), None)
        rows.append(("/".join(group_names),
                     f"= {equivalent}" if equivalent and equivalent not in group_names
                     else summaries.get(group_names) or _CLI_HANDWRITTEN_TOPLEVEL.get(group_names[0], "")))
    return rows


def _print_group_section(group: "cli_groups.Group", fire: autofire.AutoFire,
                         surface: str, via_help: bool = True) -> None:
    """One group's own screen (`cl help key`, `key` alone, `key -h`, ...): a single box,
    self-contained - its title already states the syntax for getting more detail on any one
    of its rows (`Syntax: cl help key <subcommand>`, or `Syntax: cl key <subcommand> -h` when
    reached via a bare group name/`-h` rather than the `help` command itself - see
    _group_section), and every row is copy-paste-ready to actually run - so nothing is
    printed outside the box."""
    _print_box([_group_section(group, fire, surface, via_help=via_help)], label_style=_TABLE_HEADER_STYLE)
    print(flush=True)


def _print_overview(fire: autofire.AutoFire, surface: str, verbose: bool) -> None:
    if verbose:
        # `sign` and `verify` are commands, not groups: they are listed with the shortcuts below.
        sections = [_group_section(g, fire, surface) for g in cli_groups.GROUPS
                    if not (len(g.subs) == 1 and g.subs[0].path == ())]
        sections.append(("Top-level shortcuts", _top_level_shortcuts(fire, surface)))
        _print_box(sections, label_style=_TABLE_HEADER_STYLE)
        print(flush=True)
        return
    # Non-verbose: just the command groups - the secret/file top-level shortcuts (`scat`,
    # `sls`, `ls`, ...) used to be listed here too, but were dropped from the default overview
    # (still fully working, and still discoverable via `-v`, `cl help secret`, `cl help file`)
    # to keep this screen to the one thing it answers: what are the groups. The box's own
    # title states the syntax directly, in place of a separate line above it - specifically
    # how to go from this list to more detail, since that's the one thing this exact screen
    # (the result of running `help`) leads to next.
    prefix = "cl " if surface == "cli" else ""
    title = f"Syntax: {prefix}<command>" if surface == "cli" else "Syntax: help <command>"
    # On the command line: the same everyday set as the bare `cl` screen (`help -v`, or `help <group>`, for the
    # rest); at the prompt, where create/open do not exist, the groups.
    if surface == "cli":
        rows = _main_rows()
        sections_subheader = ""     # no single "Commands:" title: _main_rows has one header per block
    else:
        # Same blocks as the command-line screen, headed the same way.
        def _row(name):
            group = next(g for g in cli_groups.GROUPS if g.name == name)
            return (group.name, group.purpose[0].upper() + group.purpose[1:])
        rows = ([_box_header_row("Luggages"), _row("luggage"), _row("key"), _BOX_BLANK_ROW,
                 _box_header_row("Secrets and files")] + [_row(n) for n in _MAIN_GROUPS_ORDER]
                + [_BOX_BLANK_ROW, _box_header_row("System"), _row("tpm"), _row("tray"),
                                              ("help", _CLI_HANDWRITTEN_TOPLEVEL["help"]),
                                              ("quit", "Close the luggage and leave the prompt")])
        sections_subheader = ""
    _print_box([(title, rows, sections_subheader)], label_style=_TABLE_HEADER_STYLE)
    print(flush=True)


def _top_level_group_equivalent(name: str) -> "str | None":
    for group in cli_groups.GROUPS:
        for sub in group.subs:
            if name in sub.top_level:
                if group.name == name and not sub.path:
                    continue
                return f"{group.name} {' '.join(sub.path)}".strip()
    for group in cli_groups.GROUPS:
        for sub in group.subs:
            if sub.path and name == (sub.cli_command or sub.command):
                return f"{group.name} {' '.join(sub.path)}".strip()
    return None


def _print_help(surface: str, words, verbose: bool = False, fire: autofire.AutoFire = None,
                invocation_parsers: dict = None, via_help: bool = True, logo: bool = True,
                own_command: bool = False) -> None:
    """Help for both surfaces. No words: the group overview (verbose: expanded). One group
    name: that group's section. `<group> <subcommand>` or a top-level command name: one
    command's card. Raises autofire.UnknownCommandError / cli_groups.GroupError for a word
    that names nothing.

    :param via_help: whether this call came from the user actually typing `help`/`-h` on
      `help` itself, as opposed to a bare group name or a trailing `-h` after some other
      command - only affects a group section's own title wording (see _group_section).
    :param logo: whether the command-line screens open with the logo (False under an error box).
    :param own_command: a bare group name means the group's own command (`sign <file>`), whose
      card is shown instead of the group's section (for that command's usage errors)."""
    words = list(words)
    fire = fire if fire is not None else cli_fire
    prefix = "cl " if surface == "cli" else ""
    if surface == "cli" and logo:
        # Every CLI help screen - the bare overview, a group's section, `-h` after a specific
        # command, a single command's card - opens with the logo, so `cl help` (in any of its
        # shapes) always reads as the same screen family. The syntax itself is no longer a
        # separate line here: each screen's own box (or, for a group section, its Usage:
        # footer; for a command card, its own Usage row) already states the exact syntax that
        # applies to IT, which a single generic "Syntax: cl <command>" line above everything
        # could never be specific enough to replace.
        global _BOX_PRELUDE
        _BOX_PRELUDE = _logo_above_box
    if not words:
        _print_overview(fire, surface, verbose)
        return
    first = words[0]
    if first in cli_groups.GROUP_BY_NAME:
        group = cli_groups.GROUP_BY_NAME[first]
        only_own = len(group.subs) == 1 and group.find(()) is not None     # `sign`, `verify`
        if len(words) == 1 and (own_command or only_own) and group.find(()) is not None:
            sub = group.find(())
        else:
            if len(words) == 1:
                _print_group_section(group, fire, surface, via_help=via_help)
                return
            resolution = cli_groups.resolve(words, surface)
            if resolution.kind == "section":
                _print_group_section(group, fire, surface, via_help=via_help)
                return
            if resolution.kind == "error":
                raise cli_groups.GroupError(resolution.message)
            if resolution.args:
                raise cli_groups.GroupError(
                    f"Unknown subcommand {' '.join(words[1:])!r} for {first!r}. "
                    f"Available: {', '.join(' '.join(s.path) for s in group.subs if s.path)}.")
            sub = resolution.sub
        title = f"{prefix}{group.name} {' '.join(sub.path)}".strip()
        cmd = _sub_command(sub, fire, surface)
        if surface == "cli" and (cmd is None):
            parsers = invocation_parsers or _build_invocation_parser()[1]
            name = sub.cli_command or sub.command
            if name in parsers:
                _print_argparse_command_help(parsers[name], title=title, summary=sub.summary,
                                             usage_words=_handwritten_usage_words(sub))
                return
            _print_command_help_box(f"{title} {sub.usage_cli or ''}", sub.summary, [])
            return
        if cmd is None:
            raise autofire.UnknownCommandError(" ".join(words))
        usage_words = _sub_usage(sub, cmd, surface)
        if surface == "cli" and not sub.machine_level:
            usage_words = " ".join(w for w in ["<luggage_path>", usage_words] if w)
        _print_autofire_command_help(
            cmd, prefix=prefix, title=title, usage=f"{title} {usage_words}".strip(),
            summary=sub.summary)
        return
    cmd = _find_command(fire, first, surface)
    if cmd is not None and not cli_groups.is_hidden(cmd):
        sub = _sub_for_command(cmd.name, surface)
        usage = (f"{prefix}{first} {sub.usage_shell}"
                 if sub is not None and surface == "shell" and sub.usage_shell else None)
        _print_autofire_command_help(cmd, prefix=prefix, usage=usage, summary=sub.summary if sub else None)
        return
    if surface == "cli" and first in _CLI_HANDWRITTEN_TOPLEVEL:
        if first == "help":
            _print_command_help_box("cl help [<group>|<command>] [-v]",
                                    _CLI_HANDWRITTEN_TOPLEVEL["help"], [])
            return
        parsers = invocation_parsers or _build_invocation_parser()[1]
        sub = _sub_for_command(first, surface)
        _print_argparse_command_help(parsers[first], title=f"cl {first}",
                                     summary=sub.summary if sub else None,
                                     usage_words=_handwritten_usage_words(sub))
        return
    raise autofire.UnknownCommandError(first)


# The top-level, one-shot `cl <command>` registry - built once. Every command that fits
# autofire's open-resource -> call -> map-return-to-exit-code -> close shape is registered
# here for real, as a thin wrapper over the same Main method the prompt runs (see
# _register_cli_wrappers). open/create/info/tpm ... stay hand-written argparse
# subparsers (see _build_invocation_parser) since none of them fit that shape. Commands
# marked hidden=True are reachable only through their group (`cl key list <path>`), never as
# a top-level word.
cli_fire = cli_groups.KebabFlagFire()
_register_categories(cli_fire)


@contextlib.contextmanager
def _open_luggage_resource(luggage_path):
    luggage = _open_luggage_or_exit(luggage_path)
    _print_open_luggage_box(luggage)
    try:
        yield luggage
    finally:
        luggage.close()


def _terminal_window_size():
    """(rows, columns, width_px, height_px) of the controlling terminal, or None if unknown."""
    return hostos.terminal_window_size()


# The one-shot commands whose stdout is a document meant to be redirected or piped (`cl sign
# <luggage_path> <path> > out`): everything the open path prints ahead of it - the
# System info banner, the Luggage info box, "Trying the TPM..." and the rest - goes to
# stderr instead, so stdout holds exactly the command's own output. On a terminal both
# streams land in the same place and nothing looks different.
_DATA_STDOUT_METHODS = frozenset({"cat_file"})


@contextlib.contextmanager
def _open_luggage_resource_boxes_to_stderr(luggage_path):
    with contextlib.redirect_stdout(sys.stderr):
        luggage = _open_luggage_or_exit(luggage_path)
        _print_open_luggage_box(luggage)
    try:
        yield luggage
    finally:
        luggage.close()


def _exit_code_lenient(rv) -> int:
    """A one-shot command's exit code from its Main method's return value: False is a failure
    (1), None (the method just finished) and True are success."""
    if rv is None:
        return 0
    return 0 if rv else 1


def _make_cli_wrapper(method_name: str):
    """A one-shot version of Main.<method_name>: same parameters (so argument parsing and
    help stay signature-driven) with the open luggage as its first, resource-supplied
    argument. Errors the prompt loop would report as a message become a message and a
    failing exit code."""
    method = getattr(Main, method_name)
    method_signature = inspect.signature(method)
    parameters = list(method_signature.parameters.values())[1:]

    def wrapper(luggage, *args, **kwargs):
        try:
            return getattr(Main(luggage=luggage), method_name)(*args, **kwargs)
        except SecretNotFoundError as ex:
            print(f"Secret {ex.secret_name!r} not found.")
        except BadPathException as ex:
            print(str(ex))
        except OSError as ex:
            print(f"{ex.filename!r}: {ex.strerror}." if ex.filename else str(ex))
        return False

    wrapper.__name__ = method_name
    wrapper.__qualname__ = f"Main.{method_name}"
    wrapper.__doc__ = method.__doc__
    wrapper.__signature__ = inspect.Signature(
        [inspect.Parameter("luggage", inspect.Parameter.POSITIONAL_OR_KEYWORD)] + parameters)
    return wrapper


# Main methods that get a one-shot twin. (print_info/`info`, `help` and `quit`; and
# the machine-level tpm ... commands are not luggage-resource commands.)
_CLI_WRAPPED_METHODS = (
    "print_secret", "print_secret_qr", "write_secret", "list_secrets", "import_secret_csv",
    "export_secret_csv", "delete_secret", "rename_secret", "secret_info",
    "print_tree", "print_file_list", "cat_file", "icat_file", "extract_file_or_dir", "insert_file_or_dir", "move",
    "delete_node", "file_info",
    "check_luggage", "backup_luggage",
    "list_keyslots", "change_password", "add_key", "remove_key",
    "sign_data",
)


def _register_cli_wrappers() -> None:
    for method_name in _CLI_WRAPPED_METHODS:
        spec = getattr(Main, method_name)._autofire_method
        resource = (_open_luggage_resource_boxes_to_stderr
                    if method_name in _DATA_STDOUT_METHODS else _open_luggage_resource)
        cli_fire.command(
            *spec.names, category=spec.category, surfaces="cli",
            resource=resource, result=_exit_code_lenient,
            **spec.meta)(_make_cli_wrapper(method_name))


_register_cli_wrappers()


@cli_fire.command("compact", category="luggage", surfaces="cli",
                  resource=_open_luggage_resource)
def _cli_compact(luggage, lazy=False):
    """Reclaim unused space in a Luggage's file without entering the interactive prompt.

    Compacts unconditionally; `cl info` reports how much there is to reclaim beforehand.
    Pass --lazy to compact only if the automatic thresholds are already met, and do nothing
    otherwise.

    :param lazy: compact only if the automatic thresholds are already met.
    """
    Main(luggage=luggage).compact_luggage(force=not parse_bool_flag(lazy))


def _build_invocation_parser():
    """The hand-written subparsers (open/create/info and the machine-level tpm ...
    commands, under their internal names). Returns (parser, {name: subparser})."""
    invocation_parser = argparse.ArgumentParser(prog="cl", add_help=False)
    invocation_subparsers = invocation_parser.add_subparsers(dest="command")
    open_parser = invocation_subparsers.add_parser(
        "open", description="Open an existing Luggage and start the interactive shell.")
    open_parser.add_argument("luggage_path")
    open_parser.add_argument(
        "--legacy", action="store_true", default=False,
        help="Upgrade an old-format Luggage while opening it (one way, no backup; asks to confirm).")
    open_parser.add_argument(
        "--no-fido2", action="store_true", default=False, dest="no_fido2",
        help="Do not try a FIDO2 keyslot if present; ask for the passphrase.")
    open_parser.add_argument(
        "--fido2", action="store_true", default=False, dest="force_fido2",
        help="Try the FIDO2 keyslot even when close to a PIN lockout.")
    open_parser.add_argument(
        "--fido2-device", type=int, default=None, dest="fido2_device_index", metavar="INDEX",
        help="Use the INDEX-th connected FIDO2 key (0-based; see `cl info --fido2`).")
    open_parser.add_argument(
        "--no-tpm", action="store_true", default=False, dest="no_tpm",
        help="Do not try a TPM keyslot if present; ask for the passphrase.")
    create_parser = invocation_subparsers.add_parser(
        "create", description=(
            "Create a new Luggage and start the interactive shell. While typing the "
            "passphrase, a strength bar shows an uncalibrated bit estimate and a ballpark "
            "time-to-crack bucket (seconds/hours/days/months/years/the age of the universe) "
            "for a conservative offline attacker against this library's default Argon2id "
            "cost - halved in effective bits to assume a quantum attacker's Grover-algorithm "
            "speedup too. A rough nudge, not a certified score: it ignores dictionary "
            "attacks, and is not accurate for a weaker kdf or cost setting."))
    create_parser.add_argument("luggage_path")
    hardware_only = create_parser.add_argument_group(
        "no passphrase",
        "Create the Luggage with NO passphrase: its only keyslot is a hardware one. A throw-away "
        "passphrase is used only while creating, never shown, and is removed once the new keyslot is "
        "proven to open the Luggage. The TPM kinds need a typed HARDWARE confirmation, --fido2 is confirmed by the touch; a lost or reset key, a TPM "
        "reset or (for the TPM ones) a firmware/boot change means the data is gone for good. On any "
        "failure the new file is deleted.").add_mutually_exclusive_group()
    hardware_only.add_argument(
        "--pass", action="store_true", default=False, dest="use_passphrase",
        help="Protect it with a passphrase (the default).")
    hardware_only.add_argument(
        "--fido2-nopin", action="store_true", default=False, dest="fido2_nopin",
        help="No passphrase: a FIDO2 key, opened by touch only.")
    hardware_only.add_argument(
        "--fido2-pin", action="store_true", default=False, dest="fido2_pin",
        help="No passphrase: a FIDO2 key, opened by touch and PIN.")
    hardware_only.add_argument(
        "--fido2", action="store_true", default=False, dest="fido2_removed", help=argparse.SUPPRESS)
    hardware_only.add_argument(
        "--tpm-machine", action="store_true", default=False, dest="tpm_machine",
        help="No passphrase: this machine's TPM, bound to firmware.")
    hardware_only.add_argument(
        "--tpm-os", action="store_true", default=False, dest="tpm_os",
        help="No passphrase: this machine's TPM, bound to boot chain.")
    create_parser.add_argument(
        "--low-memory", action="store_true", default=False, dest="low_memory",
        help="For a device with little RAM: Argon2id with 64 MiB and 3 passes instead of 2 GiB and 1. A warning is "
             "printed: every passphrase guess is about 11 times cheaper for whoever gets the file, so use a longer one.")
    info_parser = invocation_subparsers.add_parser(
        "info",
        description="Show information about a Luggage (or this machine) without opening it.")
    info_parser.add_argument("luggage_path", nargs="?", default=None)
    info_parser.add_argument(
        "--json", action="store_true", default=False,
        help="Print JSON instead of a table.")
    info_parser.add_argument(
        "--keyslots", action="store_true", default=False,
        help="Print only the keyslot kinds as JSON (no passphrase).")
    info_parser.add_argument(
        "--identity", action="store_true", default=False,
        help="Print only the identity public key (hex), ready to redirect into a file (no passphrase).")
    info_parser.add_argument(
        "--fido2", action="store_true", default=False, dest="list_fido2",
        help="List the connected FIDO2 keys with their --fido2-device index.")
    info_parser.add_argument(
        "--check", action="store_true", default=False,
        help="Also verify the rollback record (unlocks the Luggage as `open` does).")
    info_parser.add_argument(
        "-q", "--quiet", action="store_true", default=False, dest="quiet",
        help="Do not look up the latest versions on PyPI.")

    sign_verify_parser = invocation_subparsers.add_parser(
        "sign-verify", prog="cl verify",
        description="Verify a file's identity signature (from `cl sign`) against a Luggage's "
                    "public identity key - no passphrase needed, only the .lug file.")
    sign_verify_parser.add_argument("luggage_path")
    sign_verify_parser.add_argument("file")
    sign_verify_parser.add_argument("signature")

    tpm_install_parser = invocation_subparsers.add_parser(
        "tpm-install", prog="cl tpm install",
        description="Install cryptoluggage-tpmd, the TPM access-broker system service "
                    "(see 'TPM keyslot' in the README). Generates and, unless --print-only, "
                    "runs a root-privileged install script after an explicit typed "
                    "confirmation. Never touches this machine without that confirmation.")
    tpm_install_parser.add_argument(
        "--print-only", action="store_true", default=False, dest="print_only",
        help="Print the script and do nothing else.")
    tpm_status_parser = invocation_subparsers.add_parser(
        "tpm-info", prog="cl tpm info",
        description="Report the TPM access route this machine currently has. Read-only, no "
                    "root.")
    tpm_uninstall_parser = invocation_subparsers.add_parser(
        "tpm-uninstall", prog="cl tpm uninstall",
        description="Remove cryptoluggage-tpmd. Touches no users, groups, or enrolled "
                    "keyslots - they simply stop working until reinstalled.")
    tpm_uninstall_parser.add_argument(
        "--print-only", action="store_true", default=False, dest="print_only",
        help="Print the script and do nothing else.")
    tray_parsers = {}
    for name, words, description in (
            ("tray-install", "install", "Run cl gui with its tray icon from login on, as a systemd user service (no "
             "sudo). Sets up the GUI first if needed, or checks that its setup opens; on any failure it undoes what it "
             "did."),
            ("tray-uninstall", "uninstall", "Stop, disable and remove the user service made by cl tray install. The "
             "GUI's setup is kept.")):
        tray_parsers[name] = invocation_subparsers.add_parser(name, prog=f"cl tray {words}", description=description)
        tray_parsers[name].add_argument(
            "--print-only", action="store_true", default=False, dest="print_only",
            help="Show what would be written and run, and change nothing.")
    autofire.raise_usage_errors(invocation_parser)
    return invocation_parser, {
        "open": open_parser, "create": create_parser, "info": info_parser,
        "sign-verify": sign_verify_parser,
        "tpm-install": tpm_install_parser, "tpm-info": tpm_status_parser,
        "tpm-uninstall": tpm_uninstall_parser,
        **tray_parsers,
    }


_HANDWRITTEN_TOPLEVEL_NAMES = frozenset({"open", "create", "info", "help"})


def _command_words(tokens) -> list:
    """The command words of a token list, for messages: ["tpm", "install"] for a grouped line
    (["key", "tpm", "info"] for a sub-subcommand), or just the first word."""
    resolution = cli_groups.resolve(tokens, "shell")
    if resolution.kind == "command" and resolution.sub.path:
        return [resolution.group.name, *resolution.sub.path]
    return [tokens[0]]


def _usage_error_title_and_body(message: str, positionals: list = None, given: list = None) -> tuple:
    """(what went wrong in a few words, one body line) for the text of an argparse error.

    :param positionals: the command's mandatory positional names, in order, and
    :param given: the positional words it was given - when both are known and the missing ones
      are exactly the rest, the body also says what each given word was taken as (`cl sign
      file.c`: "Missing: <file> (got file.c as <luggage_path>).")."""
    required = re.match(r"the following arguments are required: (.*)", message)
    if required:
        missing = [name.strip() for name in required.group(1).split(",") if name.strip()]
        body = "Missing: " + ", ".join(
            name if name.startswith(("-", "<", "(")) else f"<{name}>" for name in missing)
        positionals, given = list(positionals or []), list(given or [])
        if given and positionals[len(given):] == missing:
            taken = ", ".join(f"{word} as <{name}>" for word, name in zip(given, positionals))
            body += f" (got {taken})"
        return "missing arguments", body + "."
    unrecognized = re.match(r"unrecognized arguments: (.*)", message)
    if unrecognized:
        items = unrecognized.group(1).split()
        if all(item.startswith("-") for item in items):
            return "unknown option", f"Unknown option: {' '.join(items)}."
        if not any(item.startswith("-") for item in items):
            return "too many arguments", f"Unexpected: {' '.join(items)}."
        return "unexpected arguments", f"Unexpected: {' '.join(items)}."
    return "invalid arguments", message[:1].upper() + message[1:].rstrip(".") + "."


def _exit_with_usage_error(words, message: str, positionals: list = None,
                           args: list = ()) -> None:
    """A command run with missing, extra or unknown arguments: a styled error box naming the
    command and what is wrong, then that command's help card (no raw argparse text), and the
    same exit status argparse used, 2. positionals: the command's mandatory positional names
    in order; args: what it was given (see _usage_error_title_and_body)."""
    given = [a for a in args if not a.startswith("-")]
    what, body = _usage_error_title_and_body(message, positionals, given)
    sys.stdout.flush()
    try:
        _print_help("cli", list(words), via_help=False, logo=False, own_command=True)
    except (autofire.UnknownCommandError, cli_groups.GroupError):
        pass
    print(flush=True)
    _print_error_line(body, arguments=positionals)
    sys.exit(2)


def _run_help_or_exit(words, verbose: bool, via_help: bool = True) -> None:
    try:
        _print_help("cli", words, verbose=verbose, via_help=via_help)
    except (autofire.UnknownCommandError, cli_groups.GroupError) as ex:
        _print_error_line(f"{ex} Run `cl help` to see the command groups.")
        sys.exit(1)
    sys.exit(0)


def __main__():
    global _BOX_PRELUDE
    hostos.prepare_console()
    # A truncated --help (`--he`, `--hel`) is still a request for help: without this it fell through to
    # argparse's plain, unboxed usage text (argparse accepts unique abbreviations).
    argv = ["--help" if (a.startswith("--he") and "--help".startswith(a)) else a for a in sys.argv[1:]]
    # `cl` with nothing, `cl -h/--help [-v]`, `cl help ...`, `cl <group>` and `-h` after any
    # command show boxes only: no System info banner, no luggage opened.
    if argv and argv[0] == "serve":          # hidden: JSON-lines method server (cryptoluggage/serve.py)
        from cryptoluggage import serve
        sys.exit(serve.main(argv[1:]))
    if argv and argv[0] == "gui":            # the browser interface (cryptoluggage/web.py)
        if any(a in cli_groups.HELP_FLAGS for a in argv[1:]):
            _BOX_PRELUDE = _logo_above_box
            if argv[1] in ("setup", "reset"):
                _print_command_help_box(
                    f"cl gui {argv[1]}",
                    "Set up the web interface: choose, in this terminal, how it will be unlocked. Never overwrites."
                    if argv[1] == "setup" else
                    "Remove the web interface's setup and set up a new one, from any directory. Shows what it "
                    "removes and asks for the word RESET; needs a terminal. Your luggages are not affected.",
                    [])
                sys.exit(0)
            _print_command_help_box(
                "cl gui [--no-browser] [--no-tray] [--no-idle-exit] [<luggage_path>]",
                "Open the web interface in your browser. The first time, it is set up here in the terminal "
                "(also: cl gui setup; to start over: cl gui reset).",
                [("<luggage_path>", "A luggage to offer on the unlock page."),
                 ("--no-idle-exit", "Do not stop after 30 minutes without use (the tray service does this)."),
                 ("--no-browser", "Only print the address; do not open the browser."),
                 ("--no-tray", "No tray icon (green padlock: GUI closed, orange: open; a click opens the page). "
                               "Also off when CRYPTOLUGGAGE_NO_TRAY is set.")])
            sys.exit(0)
        from cryptoluggage import web
        sys.exit(web.main(argv[1:]))
    if not argv:
        _print_cli_welcome()
        sys.exit(-1)
    if argv[0] in cli_groups.HELP_FLAGS:
        _run_help_or_exit([], verbose=any(a in cli_groups.VERBOSE_FLAGS for a in argv[1:]))

    resolution = cli_groups.resolve(argv, "cli")
    if resolution.kind == "section":
        _run_help_or_exit([resolution.group.name], verbose=False, via_help=False)
    if resolution.kind == "error":
        _print_cli_welcome(resolution.message)
        sys.exit(2)
    name, args = resolution.command, resolution.args
    if resolution.kind == "toplevel":
        cli_visible = {n for cmd in cli_fire.commands(surface="cli")
                       if not cli_groups.is_hidden(cmd) for n in cmd.names}
        if name not in cli_visible | _HANDWRITTEN_TOPLEVEL_NAMES:
            _print_cli_welcome(f"Unrecognized command {name!r}.")
            sys.exit(2)
    words = ([resolution.group.name] + list(resolution.sub.path)
             if resolution.kind == "command" else [name])
    if name == "help":
        topic = [a for a in args if a not in cli_groups.VERBOSE_FLAGS + cli_groups.HELP_FLAGS]
        if not topic and any(a in cli_groups.HELP_FLAGS for a in args):
            _run_help_or_exit(words, verbose=False)     # help for `help` itself
        _run_help_or_exit(topic, verbose=any(a in cli_groups.VERBOSE_FLAGS for a in args))
    if any(a in cli_groups.HELP_FLAGS for a in args):
        _run_help_or_exit(words, verbose=False, via_help=False)
    # System info first, on every command - except the info family (`info`, `luggage info`,
    # and the two no-session identity commands below (same reasoning: no
    # passphrase, no open Luggage, stay clean/quiet by design), which print their own output
    # only. For a command whose stdout is a document (`cl file cat ... > out`) the
    # banner goes to stderr, like the boxes its resource prints (see
    # _open_luggage_resource_boxes_to_stderr). `cl tpm install` has no banner (`cl info` shows
    # that), and nor has `cl tpm uninstall --print-only`: what --print-only prints is saved and
    # checked against the announced SHA-256, so stdout must be the script alone.
    cli_command = next((cmd for cmd in cli_fire.commands(surface="cli") if name in cmd.names), None)
    # Wrong arguments are reported before anything else is printed: no logo, no System info.
    try:
        if cli_command is not None:
            cli_fire.build_argparser(prog="cl").parse_args([name, *args])
        else:
            parsed = _build_invocation_parser()[0].parse_args([name, *args])
    except autofire.UsageError as ex:
        if cli_command is not None:
            positionals = [p.name for p in (*cli_command.resource_params, *cli_command.params)
                           if p.required]
        else:
            parser = _build_invocation_parser()[1].get(name)
            positionals = [a.dest for a in (parser._actions if parser else ())
                           if not a.option_strings and a.nargs is None]
        _exit_with_usage_error(words, ex.message, positionals, args)
    banner_printed = name not in ("info", "sign-verify", "tpm-install") and not (
        name == "tpm-uninstall" and parsed.print_only)       # parsed: also an abbreviated --print-only
    banner_to_stderr = (cli_command is not None
                        and cli_command.resource is _open_luggage_resource_boxes_to_stderr)
    if name in ("open", "create") or (name == "info" and not {"--json", "--keyslots", "--identity"} & set(args)):
        # The logo on top, then everything else exactly as before it (open/create: System
        # info banner, opening/creating the Luggage, its info box, then the interactive
        # prompt; info: its own System info / Luggage info box(es), also under `luggage
        # info`). --json must stay pure JSON on stdout, so it skips the logo too.
        _BOX_PRELUDE = _logo_above_box
    if banner_printed:
        with contextlib.redirect_stdout(sys.stderr) if banner_to_stderr else contextlib.nullcontext():
            _print_system_banner()
    if cli_command is not None:
        try:
            exit_code = cli_fire.run_cli([name, *args], prog="cl")
        except autofire.UsageError as ex:
            positionals = [p.name for p in (*cli_command.resource_params, *cli_command.params)
                           if p.required]
            _exit_with_usage_error(words, ex.message, positionals, args)
        sys.exit(exit_code)

    invocation_parser, invocation_parsers = _build_invocation_parser()
    try:
        options = invocation_parser.parse_args([name, *args])
    except autofire.UsageError as ex:
        parser = invocation_parsers.get(name)
        positionals = [a.dest for a in (parser._actions if parser else ())
                       if not a.option_strings and a.nargs is None]
        _exit_with_usage_error(words, ex.message, positionals, args)
    # Only ever set True by the "create" branch below: `cl create` makes the Luggage and exits (open it afterwards
    # with `cl open`, which re-checks the passphrase or key just set); every other command enters the prompt.
    exit_after_create = False
    if options.command == "open":
        luggage = _open_luggage_or_exit(
            options.luggage_path, legacy=options.legacy, no_fido2=options.no_fido2,
            force_fido2=options.force_fido2, fido2_device_index=options.fido2_device_index,
            no_tpm=options.no_tpm)
    elif options.command == "create":
        exit_after_create = True
        # Check existence BEFORE ever prompting for a passphrase: create_new() itself would
        # catch this too (its own O_EXCL open), but only after the user has already typed and
        # confirmed one for nothing - a wasted, sensitive-input round trip for a mistake this
        # cheap to catch upfront.
        create_path = os.path.expanduser(options.luggage_path)
        if os.path.lexists(create_path):
            print(f"Luggage file {create_path} already exists. Refusing to overwrite it - "
                  f"delete it manually first if you want to proceed.")
            sys.exit(-1)
        if options.fido2_removed:
            print(_FIDO2_REMOVED_MESSAGE)
            sys.exit(-1)
        if options.low_memory and (options.fido2_nopin or options.fido2_pin or options.tpm_machine or options.tpm_os):
            print("--low-memory only applies to a passphrase (it lowers the memory Argon2id needs): a luggage "
                  "protected by a FIDO2 key or the TPM alone has no passphrase to make cheaper.")
            sys.exit(-1)
        hardware_keyslot, hardware_mode = (
            ("fido", "nopin") if options.fido2_nopin else
            ("fido", "pin") if options.fido2_pin else
            ("tpm", "machine") if options.tpm_machine else
            ("tpm", "os") if options.tpm_os else (None, None))
        # Refuses to create anything until the passphrase is fully set up: typed, shown the
        # strength bar, then re-typed and matched - create_new() below is the only thing that
        # actually touches disk, and it is reached only past all of that. With one of those options there
        # is no passphrase at all: no prompt, no strength bar.
        if hardware_keyslot is not None:
            passphrase = confirmed_passphrase = bytearray()
            luggage = _create_hardware_only_luggage(create_path, hardware_keyslot, hardware_mode, False)
        else:
            if options.low_memory:
                print_low_memory_warning()
            passphrase = getpass_bytes("Passphrase: ")
            print_strength_bar(passphrase, _slot_guesses_per_second({
                "kdf": "argon2id", "argon2_memory_cost_kib": LuggageParams.low_memory_argon2_memory_cost_kib,
                "argon2_time_cost": LuggageParams.low_memory_argon2_time_cost}) if options.low_memory else None)
            confirmed_passphrase = getpass_bytes("Confirm passphrase: ")
        try:
            if hardware_keyslot is not None:
                pass
            elif passphrase == confirmed_passphrase:
                try:
                    # No --format-version flag any more (removed 2026-10-10 along with
                    # format_version 2 - see ROADMAP.md): create_new()'s own default
                    # (LuggageParams.current_format_version, 2) is the only thing `cl create`
                    # can produce.
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore", cryptoluggage.LowMemoryKdfWarning)      # printed above, in full
                        luggage = cryptoluggage.Luggage.create_new(
                            path=create_path, passphrase=passphrase, low_memory=options.low_memory)
                except FileExistsError as ex:
                    # Still possible (TOCTOU): something created the file between the check
                    # above and this call. Same message either way.
                    print(str(ex))
                    sys.exit(-1)
            else:
                print("Passwords do not match. Try again.")
                sys.exit(-1)
        finally:
            zero_bytearray(passphrase)
            zero_bytearray(confirmed_passphrase)
    elif options.command == "info":
        if options.list_fido2:
            try:
                keys = _connected_fido2_keys()
            except Exception as ex:             # the fido2 package missing, or no HID access
                print(f"Cannot list FIDO2 keys: {ex}")
                sys.exit(1)
            if options.json:
                print(json.dumps([{"index": i, "name": n, "path": p} for i, n, p in keys]))
            else:
                _print_box([("FIDO2 keys", [(str(i), f"{n} ({p})" if p else n) for i, n, p in keys]
                             or [("-", "no FIDO2 key connected")])])
            sys.exit(0)
        if options.luggage_path is None:
            print_luggage_info(None, as_json=options.json, check_updates=not options.quiet)
            sys.exit(0)
        if options.identity:
            try:
                luggage_id = cryptoluggage.Luggage.inspect(
                    os.path.expanduser(options.luggage_path)).get("luggage_id")
            except FileNotFoundError as ex:
                print(str(ex), file=sys.stderr)
                sys.exit(1)
            if not luggage_id or len(luggage_id) != 5184:
                print(f"{options.luggage_path!r} has no ML-DSA-87 identity (not format_version 2).",
                      file=sys.stderr)
                sys.exit(1)
            print(luggage_id)
            sys.exit(0)
        if options.keyslots:
            kinds = cryptoluggage.keyslot_kinds(os.path.expanduser(options.luggage_path))
            if kinds is None:
                print(json.dumps({"error": "cannot read the keyslots of that file"}))
                sys.exit(1)
            print(json.dumps(kinds))
            sys.exit(0)
        try:
            info = cryptoluggage.Luggage.inspect(os.path.expanduser(options.luggage_path))
        except FileNotFoundError as ex:
            print(str(ex))
            sys.exit(-1)
        if info.get("format_version", 0) >= 2:
            public_counts = cryptoluggage.Luggage.public_keyslot_counts(
                os.path.expanduser(options.luggage_path))
            if public_counts is not None:
                info["keyslot_counts_public"] = public_counts
        if options.check and "format_version" in info and info["format_version"] >= 2:
            # The regular login pathway (TPM keyslot, FIDO2 key, then the passphrase), read-only:
            # the rollback record is checked, never updated, and no new baseline is accepted.
            # --json keeps stdout pure JSON: the unlock progress lines go to stderr then.
            with contextlib.redirect_stdout(sys.stderr) if options.json else contextlib.nullcontext():
                luggage = _open_luggage_or_exit(options.luggage_path, update_rollback_detector=False)
            try:
                info["rollback_check"] = luggage.check_rollback_detector()
                info["secret_count"] = len(luggage.secrets)
                info["keyslot_counts"] = _keyslot_counts(luggage)
                info["master_key_length_bytes"] = len(luggage._raw_master_key_bytes())
                info["file_row_count"] = _authenticated_file_count(luggage)
            finally:
                luggage.close()
        print_luggage_info(info, as_json=options.json, check_updates=not options.quiet)
        sys.exit(1 if ("error" in info or "params_error" in info) else 0)
    elif options.command == "sign-verify":
        # Deliberately NOT dispatched through the normal open-session machinery (unlike
        # `sign`): verifying needs only the Luggage's plaintext public identity key, so no
        # passphrase prompt (Luggage.inspect(), like `cl info` without --check).
        message = Main._read_file_bytes(options.file)
        record = Main._read_record(options.signature)
        if message is None or record is None:
            sys.exit(-1)
        try:
            luggage_id = cryptoluggage.Luggage.inspect(
                os.path.expanduser(options.luggage_path)).get("luggage_id")
        except OSError as ex:                       # not there, or not a regular file
            print(str(ex))
            sys.exit(-1)
        if not luggage_id or len(luggage_id) != 5184:
            print(f"{options.luggage_path!r} has no ML-DSA-87 identity (not format_version 2).")
            sys.exit(-1)
        if cryptoluggage.verify_identity_signature(luggage_id, message, record):
            print("Valid signature.")
            sys.exit(0)
        print("INVALID signature.")
        sys.exit(1)
    elif options.command == "tpm-info":
        print(_tpm_status_report())
        sys.exit(0)
    elif options.command == "tpm-install":
        _cli_tpm_install(print_only=options.print_only)
        sys.exit(0)
    elif options.command == "tpm-uninstall":
        _cli_tpm_uninstall(print_only=options.print_only)
        sys.exit(0)
    elif options.command in ("tray-install", "tray-uninstall"):
        from cryptoluggage import tray_service
        run = tray_service.install if options.command == "tray-install" else tray_service.uninstall
        sys.exit(run(print_only=options.print_only))
    else:
        raise RuntimeError(f"Unrecognized command {options.command}")
    del options

    index = 0
    speed = 1
    main = Main(luggage=luggage)
    # Show the same System info/Luggage info boxes `info` prints, once, right as the
    # interactive session starts - immediate context (format version, KDF, size, signature
    # chain...) about the Luggage just opened/created, without the user having to ask.
    main._print_session_info(quiet=False, include_system=not banner_printed)
    print()
    print_upgrade_recommendation_if_needed(luggage)
    print_tpm_os_incompatibility_warning_if_needed(luggage)
    if exit_after_create:
        # `cl create` ends here: the human has seen the creation/keyslot output, and must open the
        # Luggage again before adding anything, which re-checks the passphrase or key just set.
        main._close_and_exit(f"Luggage created at {os.path.abspath(luggage.path)}.")
    # Only now: it needs a console, which `cl create` run from a script on Windows does not have.
    session = prompt_toolkit.PromptSession(completer=_PromptCompleter(main), complete_while_typing=False)
    while True:
        try:
            prompt = "Luggage"
            formatted_text = prompt_toolkit.formatted_text.FormattedText([
                ("#ffe37d bold", "◐ "),
                ("#aaaaaa bold", prompt[:index]),
                (_BOX_ACCENT_STYLE, prompt[index]),
                ("#aaaaaa bold", prompt[index + 1:]),
                ("#ffe37d bold", " ◑ "),
            ])
            index += speed
            speed = -speed if not 0 < index < len(prompt) - 1 else speed

            commands = hostos.split_command_line(
                session.prompt(formatted_text, auto_suggest=prompt_toolkit.auto_suggest.AutoSuggestFromHistory()))
            if not commands:
                continue
            _dispatch_prompt_line(main, commands)
        except (KeyboardInterrupt, EOFError):
            main.exit_luggage()


def _dispatch_prompt_line(main: Main, commands: list) -> None:
    """One prompt line (already split): dispatch it and turn errors into the prompt's message
    boxes, so one bad command (a typo'd path, a library bug, anything) never takes down the
    whole interactive session - the user would otherwise have to re-open the Luggage (and
    re-type the passphrase) just to recover from one mistake. `KeyboardInterrupt`/`SystemExit`
    (`exit`/`quit`) are BaseException subclasses, not Exception, so the broad catch-all below
    never intercepts them - exiting still works exactly as before. `EOFError` IS an Exception
    subclass (unlike those two) and genuinely needs its own explicit re-raise, see below -
    a command that prompts for more input of its own can hit EOF on that nested read, and the
    prompt loop one level up already has its own dedicated handler for exactly that."""
    # The words the messages below name: the group and subcommand for a grouped line (`key
    # install`), the group a `help <group> ...` line asked about, or the bare first word.
    name = " ".join(_command_words(commands))
    group_word = (commands[1] if commands[0] == "help" and len(commands) > 1
                  else commands[0])
    try:
        main.dispatch_tokens(commands)
    except autofire.UnknownCommandError as ex:
        _print_error_line(
            f"Unrecognized command {ex.name or name!r}. Type 'help' to see available commands.")
    except cli_groups.GroupError as ex:
        _print_error_line(f"{ex} Type 'help {group_word}' to see the group.")
    except autofire.SurfaceError:
        # Unreachable today (every command self.fire holds is registered surfaces="shell") -
        # kept for the same reason autofire itself raises a distinct type for it: a future
        # command added to this registry without surfaces="shell" should fail with a clear
        # message, not a KeyError/TypeError.
        _print_error_line(f"Command {name!r} is not available in the interactive shell.")
    except autofire.ArgumentError as ex:
        try:
            _print_help("shell", list(_command_words(commands)), fire=main.fire, via_help=False, logo=False)
            print(flush=True)
        except (autofire.UnknownCommandError, cli_groups.GroupError):
            pass
        _print_error_line(f"Invalid parameters for command {name!r}: {ex}")
    except SecretNotFoundError as ex:
        _print_error_line(f"Secret {ex.secret_name!r} not found.")
    except EOFError:
        # A command that itself prompts for more input (key pass's old/new passphrase,
        # a typed confirmation, etc.) can hit EOF on that NESTED read - e.g. scripted/piped
        # stdin running out mid-command. EOFError is an Exception subclass, so the broad
        # catch-all below would otherwise swallow it into an error box - but the outer
        # prompt loop (one level up) already has its own dedicated `except (KeyboardInterrupt,
        # EOFError): main.exit_luggage()` handler specifically for this, and every existing
        # test/caller already depends on an EOF propagating all the way there, not being
        # treated as an ordinary command failure. Re-raise, unhandled, on purpose.
        raise
    except Exception as ex:
        # Catch-all, deliberately last and deliberately broad: anything NOT already handled
        # above by its own specific type (a missing file, a value out of range deep inside
        # the library, a genuine bug) still leaves the session usable instead of crashing the
        # whole `cl` process. CRYPTOLUGGAGE_DEBUG=1 also prints the full traceback, for
        # developers/agents diagnosing a real problem - off by default so an ordinary user
        # just sees one clean line, not a wall of Python internals.
        _print_error_line(f"Command {name!r} failed: {type(ex).__name__}: {ex}")
        if os.environ.get("CRYPTOLUGGAGE_DEBUG") == "1":
            traceback.print_exc()


if __name__ == '__main__':
    __main__()
