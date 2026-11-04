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
import prompt_toolkit
import prompt_toolkit.auto_suggest
from prompt_toolkit import print_formatted_text
from prompt_toolkit.completion import WordCompleter
from prompt_toolkit.shortcuts import CompleteStyle
import qrcode
import re
import secrets
import shlex
import shutil
import socket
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

from packaging.version import InvalidVersion
from packaging.version import parse as parse_version

import cryptography
import cryptoluggage
from cryptoluggage import autofire
from cryptoluggage import model
from cryptoluggage import cli_groups
from cryptoluggage.luggage import (BadPathException, OverwriteRefuseError,
                                   InvalidLuggageParamsError, LuggageParams,
                                   KeyslotError, PassphraseFactor,
                                   CentralIndex, _walk_node_chain)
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
        rows.append(("Hardware key support", f"not installed ({ex})", _BOX_WARN_STYLE))
    else:
        rows.append(("Hardware key support", "available", _BOX_OK_STYLE))
    # TPM support: which access route is currently available, WITHOUT actually touching the
    # TPM (no hello()/subprocess/RPC here - just "is there a route at all"), so `cl info` stays
    # fast and side-effect-free by default, matching every other System info row.
    from cryptoluggage.tpm_keyslot import select_backend, DaemonBackend
    backend = select_backend()
    if backend is None:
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


def _print_logo(open: bool = False) -> None:
    """Print _LOGO_LINES (the CRYPTO/LUGGAGE wordmark), one blank row, then the padlock (locked by
    default; the open one when open=True, for a context where the Luggage is already known to be
    unlocked) - all in the orange accent, unconditionally (prompt_toolkit itself falls back to plain text when the
    terminal can't show color)."""
    # NB: `open` here is this flag; the builtin open() is not used in this function.
    # print_formatted_text always ends its own output with a newline (like print()), so the
    # LAST line must not carry one of its own too - joined with "\n" between lines only, same
    # as _print_box's own last fragment ("...╯", no trailing "\n").
    padlock = _LOGO_PADLOCK_OPEN if open else _LOGO_PADLOCK_LOCKED
    lines = [*_LOGO_LINES, "", *padlock]
    fragments = [(_BOX_ACCENT_STYLE, "\n".join(lines))]
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=sys.stdout)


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


def _box_widths(sections: list) -> tuple:
    """(label_width, content_width) computed across every row of `sections`. Factored out of
    _print_box so several separately-printed boxes (one per section - see print_luggage_info)
    can still share one column alignment, exactly as if they were one combined box.

    A section is (title, rows) or (title, rows, subheader) - see _print_box."""
    all_rows = [row for section in sections for row in section[1] if row[0] is not None]
    label_width = max((_row_value_length(row[0]) for row in all_rows), default=0)
    value_width = max((_row_value_length(row[1]) for row in all_rows), default=0)
    content_width = max([len(section[0]) for section in sections] + [label_width + 3 + value_width])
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


def _print_box(sections: list, widths: tuple = None) -> None:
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
    """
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

    fragments = [(_BOX_ACCENT_STYLE, "╭" + "─" * (content_width + 2) + "╮\n")]
    for section_index, section in enumerate(sections):
        title, rows = section[0], section[1]
        subheader = section[2] if len(section) > 2 else "Commands:"
        if section_index > 0:
            fragments.append(_BLANK_ROW)
        fragments.append((_BOX_ACCENT_STYLE, "│ "))
        left_pad, right_pad = _title_padding(title)
        if title.startswith(_SYNTAX_PREFIX):
            fragments.append((_BOX_ACCENT_STYLE, " " * left_pad + "Syntax:"))
            rest = title[len(_SYNTAX_PREFIX):]
            placeholder_match = _PLACEHOLDER_TAIL.match(rest)
            head = placeholder_match.group(1) or "" if placeholder_match else rest
            placeholder = placeholder_match.group(2) if placeholder_match else ""
            fragments.append((_BOX_VALUE_STYLE, " " + head))
            if placeholder:
                fragments.append((_BOX_VALUE_BOLD_STYLE, placeholder))
            fragments.append((_BOX_VALUE_STYLE, " " * right_pad))
        else:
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
                fragments.append(_BLANK_ROW)
                continue
            label, value = row[0], row[1]
            fragments.append((_BOX_ACCENT_STYLE, "│ "))
            if isinstance(label, list):
                fragments.append((_BOX_LABEL_STYLE,
                                 " " * max(0, label_width - _row_value_length(label))))
                fragments.extend(label)
            else:
                fragments.append((_BOX_LABEL_STYLE, label.rjust(label_width)))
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
    fragments += _row([(_BOX_LABEL_STYLE, h) for h in headers])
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
        if paragraph.startswith("• "):
            lines.extend(textwrap.wrap(paragraph, width=max_width, subsequent_indent="  ") or [""])
        else:
            lines.extend(textwrap.wrap(paragraph, width=max_width) or [""])
    content_width = max(len(line) for line in [*lines, title or ""])
    fragments = [(_BOX_ACCENT_STYLE, "╭" + "─" * (content_width + 2) + "╮\n")]
    if title:
        fragments += [(_BOX_ACCENT_STYLE, "│ "), (_BOX_WARN_STYLE, title.ljust(content_width)),
                      (_BOX_ACCENT_STYLE, " │\n")]
    for line in lines:
        fragments.append((_BOX_ACCENT_STYLE, "│ "))
        fragments.append((style, line.ljust(content_width)))
        fragments.append((_BOX_ACCENT_STYLE, " │\n"))
    fragments.append((_BOX_ACCENT_STYLE, "╰" + "─" * (content_width + 2) + "╯"))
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
    """Return e.g. '2 (cryptoluggage >= v4.0.0)' for display, falling back gracefully for an
    unknown (future) format_version this running version doesn't know the introduction
    version of."""
    since_version = _FORMAT_VERSION_SINCE_VERSION.get(format_version)
    if since_version is None:
        return str(format_version)
    return f"{format_version} (cryptoluggage >= v{since_version})"


_KEYSLOT_KIND_NAMES = {"passphrase": "passphrase", "fido2": "fido2 (hardware key)",
                       "fido2-nopin": "fido2-nopin", "fido2-pin": "fido2-pin",
                       "tpm2": "tpm2 (TPM)", "unreadable": "unreadable"}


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


def _read_identity_public_key_hex(luggage_path: str = None, public_key: str = None,
                                  public_key_file: str = None) -> str:
    """Resolve a bare ML-DSA-87 public-key hex string (5184 hex chars) from exactly one of
    --luggage-path/--public-key/--public-key-file. CLI-only (`cl sign verify`'s hand-written
    argparse command, the external-verifier use case with no Luggage of its own open at
    all) - the shell's own `sign verify` (Main.verify_identity) always uses this session's
    own identity instead and never reaches here; it has no override flags (owner's
    request: "each luggage uses its own"). Raises ValueError with a user-facing message on
    a bad combination, an unreadable source, or a key that isn't a format_version 2
    ML-DSA-87 identity (not the 32-char uuid of format_version 1, or absent entirely).

    No passphrase, no open Luggage, and no .lug file at all required for --public-key/
    --public-key-file; --luggage-path reads only the plaintext params row via
    Luggage.inspect(), same as `cl info` does without a passphrase."""
    given = [name for name, val in (("--luggage-path", luggage_path),
                                    ("--public-key", public_key),
                                    ("--public-key-file", public_key_file)) if val]
    if len(given) > 1:
        raise ValueError(
            f"Only one of --luggage-path, --public-key, or --public-key-file is accepted "
            f"(got: {', '.join(given)}).")
    if not given:
        raise ValueError(
            "One of --luggage-path, --public-key, or --public-key-file is required.")
    elif luggage_path:
        try:
            info = cryptoluggage.Luggage.inspect(os.path.expanduser(luggage_path))
        except FileNotFoundError as ex:
            raise ValueError(str(ex)) from ex
        luggage_id = info.get("luggage_id")
    elif public_key:
        luggage_id = public_key.strip()
    else:
        try:
            with open(os.path.expanduser(public_key_file), "r") as f:
                luggage_id = f.read().strip()
        except OSError as ex:
            raise ValueError(f"Cannot read {public_key_file!r}: {ex.strerror or ex}.") from ex
    if not luggage_id or len(luggage_id) != 5184:
        raise ValueError(
            "Not an ML-DSA-87 identity public key: expected 5184 hex characters, got "
            f"{0 if not luggage_id else len(luggage_id)}.")
    return luggage_id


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
        _print_box([("System info", _system_info_rows(check_updates=check_updates))])
        # flush=True: print_formatted_text's own writes bypass Python's regular stdout
        # buffer, so a plain, unflushed print() here can land AFTER the box once stdout is
        # piped/redirected (block-buffered) instead of a TTY (line-buffered).
        print(flush=True)
        print("Usage: cl info <luggage_path> to inspect a specific Luggage file.")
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
            # WARN (amber) otherwise - a nudge towards `cl luggage upgrade`/`cl key pass`, not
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
            # and `cl create`/`key pass`/`luggage upgrade` all default to the best KDF alongside
            # the best format_version - coloring both would just repeat the same nudge twice.
            # Only worth a row when it is NOT the default every new Luggage gets (argon2id, 2 GiB, 1 pass, 4 lanes):
            # an old pbkdf2 file or custom Argon2 settings. A default KDF is not information.
            _default_kdf = (info["kdf"] == "argon2id" and info.get("argon2_memory_cost_kib") == 2097152
                            and info.get("argon2_time_cost") == 1 and info.get("argon2_parallelism") == 4)
            if not _default_kdf:
                rows.append(("KDF", info["kdf"]))
                if info["kdf"] == "argon2id":
                    rows.append(("  Argon2id memory cost", f"{info['argon2_memory_cost_kib']} KiB"))
                    rows.append(("  Argon2id time cost", str(info["argon2_time_cost"])))
                    rows.append(("  Argon2id parallelism", str(info["argon2_parallelism"])))
            # There is deliberately no separate "Envelope" row any more: envelope encryption
            # (a random master key wrapped under keyslots) IS part of what format_version 2
            # means, so the "Format version" row above already says it, and its OK/WARN styling
            # is already the nudge towards `cl luggage upgrade` that a v1 Luggage needs. How many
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
        _print_box([system_section], widths=widths)
        print(flush=True)
        _print_box([luggage_section], widths=widths)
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


def getpass_bytes(prompt: str = "Password: ") -> bytearray:
    """Read a passphrase from the terminal into a mutable bytearray, without ever
    constructing an immutable Python str for it, so the caller can explicitly zero the
    buffer (zero_bytearray) once done with it - a plain str cannot be scrubbed: `del` only
    drops the reference, the original characters stay in memory until (and even after) GC.
    See README's memory-hygiene notes for the limits of this.

    POSIX only, and only when stdin is a real tty (uses termios to disable echo while reading
    raw bytes from it). On a platform without termios (e.g. Windows), or when stdin is not a
    tty (e.g. piped input, as the Docker-sandboxed legacy migration tool supports), falls back
    to getpass.getpass() and immediately copies its result into a bytearray - that fallback
    does NOT get the same guarantee, since the str getpass.getpass() returns already exists
    and cannot itself be scrubbed.
    """
    def _fallback():
        s = getpass.getpass(prompt)
        buf = bytearray(s.encode("utf-8"))
        del s
        return buf

    if termios is None:
        return _fallback()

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
        print(f"Warning: that passphrase is only {len(passphrase)} characters long. "
              f"{MIN_RECOMMENDED_PASSPHRASE_LENGTH}+ is recommended - a strong key-derivation "
              f"function slows down guessing a given passphrase, but cannot make a short or "
              f"guessable one safe. Consider `passgen` for a strong random one.")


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


def print_strength_bar(passphrase) -> float:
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
            f"~{bits:.0f} bits (est. {_format_crack_time(bits)} to crack)")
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


def _print_menu(actions: tuple, hint: str) -> None:
    """One compact line of menu actions, each as an accent key plus its meaning, then a dim hint
    saying what else can be typed."""
    fragments = [("", "  ")]
    for number, (key, label) in enumerate(actions):
        if number:
            fragments.append((_BOX_LABEL_PLAIN_STYLE, "  "))
        fragments.append((_BOX_ACCENT_STYLE, key))
        fragments.append(("", f" {label}"))
    fragments.append(("", "\n"))
    fragments.append((_BOX_LABEL_PLAIN_STYLE, f"  {hint}"))
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=sys.stdout)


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


def _ask_username(suggestions: list, label: str = "Username", default: str = None) -> str:
    """Username prompt with Tab-cycling through aliases already used elsewhere in this
    Luggage, and a bare Enter reusing the most-used one - same default-fallback convention
    as the "Secret title" prompt above (shown bracketed in the prompt text, substituted in
    code on a blank answer, rather than relying on prompt_toolkit's own buffer-prefill, which
    a scripted/piped answer does not go through the same way a real terminal does). Still
    freely retypable for a brand-new one. No completer/default at all if suggestions is
    empty (a fresh Luggage) - plain prompt, nothing to degrade. label names the prompt
    ("Username", "Identity name"); whenever there is any history the prompt says so
    ("([Tab] for history)"), and Tab completes readline-style: a typed prefix with one match is
    completed, with several the options are listed. default overrides the most-used
    suggestion as what a blank answer takes (the username prompt passes the identity name).
    """
    if default is None:
        default = suggestions[0] if suggestions else ""
    completer = WordCompleter(suggestions, ignore_case=True, sentence=True) if suggestions else None
    try:
        answer = prompt_toolkit.prompt(
            _styled_prompt(label, "; ".join(
                ([f"Enter: {default}"] if default else [])
                + (["Tab: history"] if suggestions else []))),
            completer=completer, complete_while_typing=False,
            complete_style=CompleteStyle.READLINE_LIKE) or ""
    except EOFError:
        answer = ""
    return answer.strip() or default


def _ask_new_password() -> str:
    """Password for a brand-new identity: by default (a blank answer) a random 64-char one is
    generated and printed back; answering n asks for one instead, used verbatim. Never masked,
    by design (shown in full on screen either way, same as every other secret value this CLI
    ever prints)."""
    if _ask_yes_no("Generate a random 64-char password?", True):
        password = _generate_password(length=64, alphabet_type="safe")
        print(f"Generated password: {password}")
        return password
    return _ask_line("Password")


def _generate_password(length: int = 32, alphabet_type: str = "full") -> str:
    """Core of passgen: build and return a random password string (CSPRNG via secrets.choice).

    alphabet_type: 'full' (80 chars, every common password-field symbol), 'alpha' (62 chars,
    letters+digits only), or 'safe' (66 chars, letters+digits+"-_.~" - punctuation that stays
    part of one double-click-selectable "word" in most terminal emulators' default settings,
    unlike 'full's brackets/parens/quotes - see ROADMAP.md).

    :raises ValueError: if alphabet_type is not one of the above.
    """
    alphabet_type = alphabet_type.strip().lower()
    if alphabet_type == "full":
        alphabet = r"!@#$%^&*()-_=+[]{}" + string.ascii_letters + string.digits
    elif alphabet_type == "alpha":
        alphabet = string.ascii_letters + string.digits
    elif alphabet_type == "safe":
        alphabet = string.ascii_letters + string.digits + "-_.~"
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


def _find_fido2_slot(luggage, interaction, prefer_pin: bool = False):
    """The slot_id a connected FIDO2 key opens, trying the touch-only mode first and the PIN mode
    second (or the other way round with prefer_pin), or None. Raises what find_keyslot_for_factor
    raises."""
    modes = ("required", "discouraged") if prefer_pin else ("discouraged", "required")
    for uv in modes:
        found = luggage.find_keyslot_for_factor(Fido2Factor(interaction=interaction, uv=uv))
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
# (1 -> 2, via `key pass`/`luggage upgrade` - the original format_version 2 was removed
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
    # correctly recommends the real, reachable target (2, via `key pass`/`luggage upgrade`).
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
        (_BOX_LABEL_STYLE, " or "),
        (_BOX_ACCENT_STYLE, "luggage upgrade"),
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


def _render_v2_secret(secret: "model.Secret") -> str:
    """Render a structured format_version 2 secret (model.Secret: a type_or_site string plus
    zero-or-more Identity objects, each holding open-ended typed fields and zero-or-more named
    Attachments - see ROADMAP.md's structural privacy redesign, Change D) as readable plain
    text for `secret cat`/`secret qr`'s refusal message/etc.

    Nothing is redacted: the caller explicitly asked to see THIS secret, exactly like
    format_version 1's plain `print(luggage.secrets[name])` - unlike model.Secret.__repr__,
    which redacts field values so an uncaught exception/log line never leaks one by accident.

    Attachments are listed by name/type only; `secret cat` shows their content separately
    (Main._show_attachments), since that needs the open Luggage.
    """
    lines = [f"Type/site: {secret.type_or_site}"]
    if not secret.identities:
        lines.append("(no identities)")
    for index, identity in enumerate(secret.identities, start=1):
        lines.append(f"Identity {index}: {identity.name}" if identity.name
                     else f"Identity {index}:")
        if not identity.fields:
            lines.append("  (no fields)")
        for field_name, field_value in identity.fields.items():
            value_lines = str(field_value).split("\n")
            lines.append(f"  {field_name}: {value_lines[0]}")
            # Continuation lines of a multi-line value are indented deeper than the field
            # itself, so they read as part of that field's value, not as sibling fields/
            # identities (e.g. a multi-line "notes" value used to print visually unindented,
            # looking like a second identity had started).
            lines.extend(f"    {cont}" for cont in value_lines[1:])
        if identity.attachments:
            attachment_desc = ", ".join(f"{a.name!r} ({a.type})" for a in identity.attachments)
            lines.append(f"  Attachments: {attachment_desc}")
    return "\n".join(lines)


def _v2_wrap_flat_secret(name: str, value: str) -> "model.Secret":
    """The flat name/value -> structured model.Secret mapping used for CSV import/export (and
    the format_version 1 -> 2 upgrade path) to carry a plain string over with zero
    information loss: one Identity, one field named "value" holding the original string,
    type_or_site set to the secret's own name (so it round-trips back to the same name on
    export - unlike `test/test_hardening.py`'s `_v2_secret()` test helper, which hardcodes
    type_or_site="test" for test brevity and is not meant to be this canonical shape)."""
    return model.Secret(type_or_site=name, identities=[model.Identity(fields={"value": value})])


_KEY_VALUE_LINE = re.compile(r"^\s*([^\s:][^:\n]{0,39}?)\s*:\s*(.*?)\s*$")


def _v2_secret_from_csv_text(name: str, value: str) -> "model.Secret":
    """Secret for one row of the legacy headerless name,text CSV. If every non-blank line of
    the text is `key: value` (keys unique), the lines become sibling typed fields of ONE
    Identity (e.g. `user`, `pass`); otherwise (any other line, duplicate keys, no lines) the
    text is kept verbatim in a single "value" field (_v2_wrap_flat_secret), losing nothing."""
    fields = {}
    for line in value.splitlines():
        if not line.strip():
            continue
        match = _KEY_VALUE_LINE.match(line)
        if match is None or match.group(1) in fields:
            return _v2_wrap_flat_secret(name, value)
        fields[match.group(1)] = match.group(2)
    if not fields or list(fields) == ["value"]:
        return _v2_wrap_flat_secret(name, value)
    return model.Secret(type_or_site=name, identities=[model.Identity(fields=fields)])


def _v2_unwrap_flat_secret(name: str, secret: "model.Secret") -> "str | None":
    """Inverse of _v2_wrap_flat_secret: returns the flat string value if secret is EXACTLY in
    that shape (type_or_site == name, exactly one Identity, exactly one field named "value",
    no attachments) - None if it has grown beyond what two CSV columns can represent without
    silently dropping data (more identities/fields/attachments, or a type_or_site that no
    longer matches the secret's own name)."""
    if secret.type_or_site != name or len(secret.identities) != 1:
        return None
    identity = secret.identities[0]
    if identity.attachments or list(identity.fields.keys()) != ["value"]:
        return None
    return identity.fields["value"]


# --- Richer CSV shape (2026-10-13): one row per (secret, identity), losslessly covering every
# identities/fields/attachments combination the legacy flat two-column shape above cannot -
# detected on import by its exact header row; a plain, headerless two-column file is still the
# legacy flat shape, read exactly as `import_secret_csv` always has. Attachment CONTENT never
# goes in the CSV itself (it's binary/arbitrary-size); each attachment is written to its own
# file under a caller-chosen directory, with only the filename referenced from attachments_json.
_RICH_CSV_HEADER = ["secret_name", "type_or_site", "identity_index", "fields_json",
                    "attachments_json", "identity_name"]
# The same header before identities had a `name` (still accepted on import).
_RICH_CSV_HEADER_NO_NAME = _RICH_CSV_HEADER[:-1]
# The explicit "I don't want attachment content exported at all" sentinel (owner's own
# suggestion) - metadata (name/type) still appears in attachments_json, "file" is null.
_DISCARD_ATTACHMENTS_SENTINEL = "/dev/null"


def _safe_attachment_filename(counter: int, secret_name: str, identity_index: int,
                              attachment_name: str) -> str:
    """A filesystem-safe, collision-free filename for one attachment's exported content -
    the counter alone already guarantees uniqueness; the rest is just for human readability
    when browsing the attachments_dir directly."""
    readable = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{secret_name}_{identity_index}_{attachment_name}")
    return f"{counter:04d}_{readable[:80]}"


def _export_rich_csv_rows(luggage, attachments_dir: "str | None", only_secret: "str | None" = None,
                          only_identities: "list | None" = None):
    """Build every row for the rich CSV shape, writing attachment content to attachments_dir
    as a side effect (unless attachments_dir is the discard sentinel). Raises ValueError (the
    caller turns this into a clean refusal) if any secret has an attachment and
    attachments_dir was not given at all - unlike the discard sentinel, a bare omission is
    never silently treated as "discard".

    only_secret / only_identities restrict the export to one secret and (optionally) the
    identities whose name/username is in only_identities; identity_index is renumbered from 0
    over what is exported, so the result imports like any other.
    """
    discard = attachments_dir == _DISCARD_ATTACHMENTS_SENTINEL
    if attachments_dir and not discard:
        os.makedirs(attachments_dir, mode=0o700, exist_ok=True)
    rows = []
    attachment_counter = 0
    for name, secret in sorted(luggage.secrets.items()):
        if only_secret is not None and name != only_secret:
            continue
        if not secret.identities:
            rows.append([name, secret.type_or_site, "", "{}", "[]", ""])
            continue
        selected = [(i, identity) for i, identity in enumerate(secret.identities)
                    if only_identities is None
                    or only_identities and (identity.name in only_identities
                                            or identity.fields.get("user") in only_identities)]
        for out_index, (identity_index, identity) in enumerate(selected):
            attachments_out = []
            for attachment in identity.attachments:
                if not attachments_dir:
                    raise ValueError(
                        f"Secret {name!r} (identity {identity_index}) has an attachment "
                        f"({attachment.name!r}) - pass attachments_dir (a directory to save "
                        f"attachment files into, or {_DISCARD_ATTACHMENTS_SENTINEL!r} to "
                        f"explicitly discard attachment content) to export it.")
                if discard:
                    attachments_out.append(
                        {"name": attachment.name, "type": attachment.type, "file": None})
                    continue
                attachment_counter += 1
                filename = _safe_attachment_filename(
                    attachment_counter, name, identity_index, attachment.name)
                content = luggage.get_secret_attachment(name, identity_index, attachment.name)
                out_path = os.path.join(attachments_dir, filename)
                fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(content)
                attachments_out.append(
                    {"name": attachment.name, "type": attachment.type, "file": filename})
            rows.append([name, secret.type_or_site, str(out_index),
                        json.dumps(identity.fields), json.dumps(attachments_out),
                        identity.name or ""])
    return rows


def _import_rich_csv_rows(luggage, raw_rows: list, attachments_dir: "str | None"):
    """Inverse of _export_rich_csv_rows: raw_rows excludes the header. Groups rows by
    secret_name (in file order, which is also identity_index order by construction - never
    re-sorted, so an edited-by-hand file's row order is trusted) and builds one model.Secret
    per group. Returns (secrets_by_name, pending_attachments) - pending_attachments is a list
    of (secret_name, identity_index, name, type, filename) to attach AFTER every secret is
    inserted (set_secret_attachment needs the secret to already exist)."""
    secrets_by_name = {}
    order = []
    pending_attachments = []
    for row_number, row in enumerate(raw_rows, start=2):  # +1 header, +1 1-indexed
        if len(row) not in (5, 6):
            print(f"Warning: skipping malformed row {row_number} (expected 5 or 6 columns, got "
                 f"{len(row)}).")
            continue
        name, type_or_site, identity_index_str, fields_json, attachments_json = row[:5]
        identity_name = row[5] if len(row) == 6 else ""
        try:
            fields = json.loads(fields_json)
            attachments = json.loads(attachments_json)
        except json.JSONDecodeError as ex:
            print(f"Warning: skipping row {row_number} (malformed JSON: {ex}).")
            continue
        if name not in secrets_by_name:
            secrets_by_name[name] = model.Secret(type_or_site=type_or_site, identities=[])
            order.append(name)
        secret = secrets_by_name[name]
        if identity_index_str == "":
            continue  # a secret with zero identities - nothing to add
        identity_index = len(secret.identities)
        secret.identities.append(model.Identity(fields=fields, name=identity_name or None))
        for attachment in attachments:
            filename = attachment.get("file")
            if filename is None:
                print(f"Warning: attachment {attachment.get('name')!r} on {name!r} (row "
                     f"{row_number}) has no file (discarded at export time) - skipped.")
                continue
            if not attachments_dir:
                print(f"Warning: attachment {attachment.get('name')!r} on {name!r} (row "
                     f"{row_number}) needs attachments_dir - skipped.")
                continue
            pending_attachments.append(
                (name, identity_index, attachment.get("name"), attachment.get("type"),
                 os.path.join(attachments_dir, filename)))
    return [secrets_by_name[name] for name in order], order, pending_attachments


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
        if secret_key != secret_name:
            print(f"Showing secret '{secret_name}':")
        if self.luggage.params.format_version == 2:
            secret = self.luggage.secrets[secret_name]
            print(_render_v2_secret(secret))
            self._show_attachments(secret_name, secret)
            return
        print(self.luggage.secrets[secret_name])

    # Text attachments longer than this are not dumped to the terminal by `secret cat`.
    _MAX_INLINE_TEXT_ATTACHMENT_BYTES = 64 * 1024
    _IMAGE_MAGIC = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM")

    def _show_attachments(self, secret_name: str, secret) -> None:
        """Display each attachment's content under `secret cat`: text like `cat`, an image with
        kitty's icat (if available), anything else just noted as binary."""
        for identity_index, identity in enumerate(secret.identities):
            for attachment in identity.attachments:
                data = self.luggage.get_secret_attachment(
                    secret_name, identity_index, attachment.name)
                print(f"--- {identity.label or f'Identity {identity_index + 1}'}: "
                      f"{attachment.name} ({attachment.type}, {len(data)} bytes) ---")
                is_image = (attachment.type.startswith("image")
                            or data.startswith(self._IMAGE_MAGIC)
                            or (data[:4] == b"RIFF" and data[8:12] == b"WEBP"))
                if is_image:
                    if not _icat_bytes(data):
                        print("(image; could not be displayed here)")
                    continue
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    text = None
                # PDFs, zip-based formats (docx, odt, jar...) and gzip are binary even when they happen to decode
                if text is None or "\x00" in text or data.startswith((b"%PDF-", b"PK\x03\x04", b"\x1f\x8b")):
                    print("(binary content not shown; save it with `secret extract`)")
                elif len(data) > self._MAX_INLINE_TEXT_ATTACHMENT_BYTES:
                    print(f"(text, too long to show inline: {len(data)} bytes)")
                else:
                    print(text, end="" if text.endswith("\n") else "\n")

    @autofire.method("qr", category="secrets", surfaces="shell")
    def print_secret_qr(self, secret_key, prefix="pass:"):
        """Show the contents of a secret and display a QR for all '<prefix> <pass>' lines.
        By default, prefix is 'pass:'. Spaces between the prefix and the pass, and all spaces after the pass
        are automatically ignored."""
        if self.luggage.params.format_version == 2:
            print("`secret qr` is not yet supported for format_version 2 (a secret is a "
                  "structured type_or_site + Identity/field object, not a single string to "
                  "scan 'prefix: value' lines out of - see ROADMAP.md). Use `secret cat` to "
                  "view the secret instead. Nothing was shown.")
            return False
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
        if self.luggage.params.format_version == 2:
            return self._write_secret_v2(secret_name)
        try:
            self.luggage.secrets[secret_name] = prompt_toolkit.prompt(
                f"Editing secret '{secret_name}'. ESC,Enter to save. Ctrl+C to cancel.\n\n",
                multiline=True,
                default=self.luggage.secrets[secret_name] if secret_name in self.luggage.secrets else "")
        except KeyboardInterrupt:
            print(f"Aborting editing of secret '{secret_name}'")
            pass

    def _suggest_usernames(self, user_field_only: bool = False) -> list:
        """Every identity label (its name, else its "user" field) - or, with user_field_only,
        every "user"/"username" field value - already used across this (already-decrypted,
        in-memory) Luggage's existing secrets, most-frequent first, ties broken by first-seen
        order. No persisted state anywhere - reflects only what's already open. [] on a fresh
        Luggage with no such values yet."""
        counts = collections.Counter()
        order = []
        for secret in self.luggage.secrets.values():
            for identity in secret.identities:
                name = (None if user_field_only else identity.name) \
                    or identity.fields.get("user") or identity.fields.get("username")
                if name:
                    if name not in counts:
                        order.append(name)
                    counts[name] += 1
        order.sort(key=lambda name: -counts[name])
        return order

    # --- format_version 2 secret creation/editing --------------------------------------------
    # An identity is a named account within a secret (model.Identity.name); its "user" field is
    # the login username, which may or may not equal the name. Creation asks name, username
    # (offering to reuse the name), password (offering to generate one); everything beyond that
    # is the menus: secret menu (pick / add / remove identity) -> identity menu (pick / add /
    # remove field, add / remove attachment, rename). Menus offer EXPLICIT options only: a blank
    # answer never means done/back, it just asks again (end of input means done). Existing
    # fields, identities and attachments are picked by number or by name (Tab completes), never
    # retyped. Every menu action is written to the Luggage immediately.

    @staticmethod
    def _ask_pick(prompt_text: str, names: list, on_eof: str = "d", note: str = "") -> str:
        """Prompt with Tab-completion over names (case-insensitive); returns the stripped
        answer, or on_eof at end of input (menus: "d", so a piped session ends cleanly)."""
        completer = WordCompleter(names, ignore_case=True, sentence=True) if names else None
        try:
            if isinstance(prompt_text, str):
                prompt_text = _styled_prompt(prompt_text, note)
            return (prompt_toolkit.prompt(prompt_text, completer=completer,
                                          complete_while_typing=False,
                                          complete_style=CompleteStyle.READLINE_LIKE)
                    or "").strip()
        except EOFError:
            return on_eof

    @staticmethod
    def _pick_from(answer: str, names: list):
        """The entry of names an answer designates: a 1-based number or an exact name. None if
        neither."""
        if answer in names:
            return answer
        if answer.isdigit() and 1 <= int(answer) <= len(names):
            return names[int(answer) - 1]
        return None

    @staticmethod
    def _name_taken(name: str, labels: list) -> bool:
        """Whether name equals (case-insensitively) a label already used within one secret."""
        return name.casefold() in (label.casefold() for label in labels)

    def _ask_new_identity(self, taken_labels: list = ()):
        """Ask for a new identity's mandatory part (name, username, password). None if no name
        was given or the name is already used by another identity of the same secret
        (taken_labels). The "user" field always exists and defaults to the identity name."""
        suggestions = [n for n in self._suggest_usernames() if not self._name_taken(n, taken_labels)]
        name = _ask_username(suggestions, label="Identity name").strip()
        if not name:
            print("An identity needs a name. Nothing was added.")
            return None
        if self._name_taken(name, taken_labels):
            print(f"This secret already has an identity named {name!r}; names must be unique "
                  f"within a secret. Nothing was added.")
            return None
        if _ask_yes_no(f"Use {name!r} as the username?", True):
            user = name
        else:
            user = _ask_username(self._suggest_usernames(user_field_only=True),
                                 default=name).strip()
        return model.Identity(name=name, fields={"user": user, "pass": _ask_new_password()})

    def _save_identity(self, secret_name: str, index: int, identity) -> None:
        """Replace one identity of an existing secret (attachments are carried by the object)."""
        secret = self.luggage.secrets[secret_name]
        identities = list(secret.identities)
        identities[index] = identity
        self.luggage.secrets[secret_name] = model.Secret(
            type_or_site=secret.type_or_site, identities=identities)

    def _pick_identity(self, secret, answer: str):
        """Index of the identity an answer designates: a 1-based number, or its name / user
        field (Luggage._resolve_identity_index: exact and unique). None if not resolvable."""
        if answer.isdigit():
            number = int(answer)
            return number - 1 if 1 <= number <= len(secret.identities) else None
        try:
            return cryptoluggage.Luggage._resolve_identity_index(secret, answer)
        except (KeyError, IndexError):
            return None

    def _edit_secret(self, secret_name: str) -> None:
        """The secret menu: pick an identity to edit (number or name), n=new identity,
        r=remove identity (confirmed; never the last one), d=done. A blank answer asks again."""
        while True:
            secret = self.luggage.secrets[secret_name]
            print(f"Secret {secret_name!r} - identities:")
            for number, identity in enumerate(secret.identities, start=1):
                attachments = (f"; attachments: {', '.join(a.name for a in identity.attachments)}"
                               if identity.attachments else "")
                print(f"  [{number}] {identity.label or '(unnamed)'}  "
                      f"(fields: {', '.join(identity.fields) or 'none'}{attachments})")
            labels = [i.label for i in secret.identities if i.label]
            _print_menu((("n", "new identity"), ("r", "remove identity"), ("d", "done")),
                        "Or type an identity number or name to edit it (Tab completes names).")
            choice = self._ask_pick("Identity", labels)
            if not choice:
                continue
            lowered = choice.lower()
            if lowered == "d":
                return
            if lowered == "n":
                identity = self._ask_new_identity(taken_labels=labels)
                if identity is not None:
                    self.luggage.secrets[secret_name] = model.Secret(
                        type_or_site=secret.type_or_site,
                        identities=list(secret.identities) + [identity])
                    self._edit_identity(secret_name, len(secret.identities))
            elif lowered == "r":
                if len(secret.identities) == 1:
                    print("A secret needs at least one identity; use `secret rm` to delete the "
                          "whole secret instead.")
                    continue
                answer = self._ask_pick("Identity to remove", labels, on_eof="",
                                        note="number or name")
                index = self._pick_identity(secret, answer)
                if index is None:
                    print(f"No such identity: {answer!r}.")
                    continue
                target = secret.identities[index]
                extra = (f" and its {len(target.attachments)} attachment(s)"
                         if target.attachments else "")
                if _ask_yes_no(f"Remove identity {target.label or '(unnamed)'!r}{extra}?", False):
                    remaining = [i for n, i in enumerate(secret.identities) if n != index]
                    self.luggage.secrets[secret_name] = model.Secret(
                        type_or_site=secret.type_or_site, identities=remaining)
                    print(f"Removed identity {target.label or '(unnamed)'!r}.")
            else:
                index = self._pick_identity(secret, choice)
                if index is None:
                    print(f"No such identity: {choice!r} (use n to add a new one).")
                    continue
                self._edit_identity(secret_name, index)

    def _edit_identity(self, secret_name: str, index: int) -> None:
        """The identity menu: pick a field to edit (number or name; blank keeps the value, g
        generates a 64-char password for "pass"), n=new field, r=remove field (never user/pass),
        a=add attachment (from a disk file), x=remove attachment, m=rename identity, d=done.
        A blank answer asks again. Field values are never printed here."""
        while True:
            identity = self.luggage.secrets[secret_name].identities[index]
            names = list(identity.fields)
            attachment_names = [a.name for a in identity.attachments]
            print(f"Identity {identity.label or '(unnamed)'!r} - fields:")
            for number, name in enumerate(names, start=1):
                print(f"  [{number}] {name}")
            if identity.attachments:
                print("  attachments:")
                for number, attachment in enumerate(identity.attachments, start=1):
                    print(f"  [{number}] {attachment.name} ({attachment.type})")
            _print_menu((("n", "new field"), ("r", "remove field"), ("a", "add attachment"),
                         ("x", "remove attachment"), ("m", "rename identity"), ("d", "done")),
                        "Or type a field number or name to edit it (Tab completes names).")
            choice = self._ask_pick("Field", names)
            if not choice:
                continue
            lowered = choice.lower()
            if lowered == "d":
                return
            if lowered == "n":
                target = self._ask_pick("  New field name", [], on_eof="")
                if not target:
                    continue
            elif lowered == "r":
                victim = self._pick_from(
                    self._ask_pick("  Field to remove", names, on_eof="", note="number or name"),
                    names)
                if victim is None:
                    print("  No such field.")
                elif victim in ("user", "pass"):
                    print("  user and pass cannot be removed (pick them to change their value).")
                else:
                    self._save_identity(secret_name, index, model.Identity(
                        name=identity.name, attachments=identity.attachments,
                        fields={k: v for k, v in identity.fields.items() if k != victim}))
                    print(f"  Removed field {victim!r}.")
                continue
            elif lowered == "a":
                self._add_attachment(secret_name, index)
                continue
            elif lowered == "x":
                if not identity.attachments:
                    print("  No attachments to remove.")
                    continue
                victim = self._pick_from(
                    self._ask_pick("  Attachment to remove", attachment_names, on_eof="",
                                   note="number or name"), attachment_names)
                if victim is None:
                    print("  No such attachment.")
                else:
                    self.luggage.remove_secret_attachment(secret_name, index, victim)
                    print(f"  Removed attachment {victim!r}.")
                continue
            elif lowered == "m":
                new_name = _ask_line("  New identity name",
                                     note=f"now {identity.name or ''!r}; Enter keeps it").strip()
                others = [i.label for n, i in enumerate(self.luggage.secrets[secret_name].identities)
                          if n != index and i.label]
                if new_name and self._name_taken(new_name, others):
                    print(f"  This secret already has an identity named {new_name!r}; names "
                          f"must be unique within a secret. Nothing was changed.")
                elif new_name and new_name != identity.name:
                    self._save_identity(secret_name, index, model.Identity(
                        name=new_name, fields=identity.fields,
                        attachments=identity.attachments))
                    print(f"  Renamed to {new_name!r}.")
                continue
            else:
                target = self._pick_from(choice, names)
                if target is None:
                    print("  No such field; use n to add a new one.")
                    continue
            is_pass = target == "pass"
            hint = "Enter keeps the current value" if target in identity.fields else "new field"
            value = _ask_line(f"  Value for {target!r}",
                              note=hint + ("; g generates a random 64-char one" if is_pass else ""))
            if is_pass and value.strip().lower() == "g":
                value = _generate_password(length=64, alphabet_type="safe")
                print(f"  Generated password: {value}")
            elif value == "":
                continue
            fields = dict(identity.fields)
            fields[target] = value
            self._save_identity(secret_name, index, model.Identity(
                name=identity.name, fields=fields, attachments=identity.attachments))

    def _add_attachment(self, secret_name: str, index: int) -> None:
        """Attach a disk file to one identity: path, name (default its basename), type
        (default "file"). An existing attachment of the same name is replaced."""
        disk_path = os.path.expanduser(_ask_line("  File to attach", note="disk path").strip())
        if not os.path.isfile(disk_path):
            print(f"  {disk_path!r} is not a file. Nothing was attached.")
            return
        default_name = os.path.basename(disk_path)
        att_name = _ask_line("  Attachment name", note=f"Enter: {default_name}").strip() or default_name
        att_type = _ask_line("  Attachment type", note="Enter: file").strip() or "file"
        _announce_import(disk_path)
        try:
            with open(disk_path, "rb") as f:
                data = f.read()
            self.luggage.set_secret_attachment(secret_name, index, att_name, att_type, data)
        except KeyboardInterrupt:
            print("\n  Attaching cancelled; the identity is unchanged.")
            return
        print(f"  Attached {att_name!r} ({att_type}, {len(data)} bytes).")

    def _write_secret_v2(self, secret_name: str) -> bool:
        """format_version 2's `secret set` flow. A secret here is a structured model.Secret
        (see model.py), not a string a text editor can round-trip.

        A BRAND-NEW secret (its title is the name given to the command - no prompt) asks for its
        first identity's name (Tab completes names already used), username (offering to reuse
        the name; Tab completes known usernames) and password (offering to generate a 64-char
        one), saves it, then offers the menus for anything else. An EXISTING secret goes
        straight to the secret menu (_edit_secret). Everything is saved as it is entered.
        """
        existing = self.luggage.secrets.get(secret_name)
        if existing is not None:
            print(f"Editing secret {secret_name!r} (type/site {existing.type_or_site!r}). "
                  f"Changes are saved as you make them.")
            self._edit_secret(secret_name)
            return True
        identity = self._ask_new_identity()
        if identity is None:
            print(f"Aborting: secret {secret_name!r} needs at least one identity. "
                  f"Nothing was saved.")
            return False
        self.luggage.secrets[secret_name] = model.Secret(
            type_or_site=secret_name, identities=[identity])
        print(f"Saved secret {secret_name!r}.")
        if _ask_yes_no("Add anything else (extra fields, attachments, more identities)?", False):
            self._edit_secret(secret_name)
        return True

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
    def import_secret_csv(self, csv_path, attachments_dir=None, replace=False):
        """Import a CSV of secrets into the luggage.

        Two shapes are recognized, by the first row alone:
        - The legacy flat shape (no header, at least two columns: name, value) - each row
          becomes a structured `model.Secret` in the same flat shape `_v2_wrap_flat_secret`/
          `_v2_unwrap_flat_secret` use everywhere else this mapping is needed (one Identity,
          one field named "value"). Works for format_version 1 and 2 alike. In format_version
          2, if every non-blank line of the text is `key: value`, the lines become sibling
          fields (`user`, `pass`, ...) of one Identity instead.
        - The richer shape `esecrets` now produces for format_version 2 (header row exactly
          `secret_name,type_or_site,identity_index,fields_json,attachments_json`) - one row
          per (secret, identity), losslessly covering multiple identities/fields/attachments.
          format_version 2 only.

        :param attachments_dir: only meaningful for the richer shape: the directory
          `esecrets attachments_dir=...` saved attachment files into (ignored for the flat
          shape, and for any attachment whose "file" was null - discarded at export time).
        :param replace: if not truthy (the default), importing a secret name that already
          exists in this luggage asks for a typed confirmation of how many would be
          overwritten (unchanged behavior). Pass `true` (`--replace` on the command line) to
          skip that prompt and overwrite them outright - meant for re-importing a CSV you
          already reviewed (e.g. after reshaping it) without retyping the count every time.
        """
        replace = parse_bool_flag(replace)
        with open(os.path.expanduser(csv_path), "r") as secrets_file:
            raw_rows = list(csv.reader(secrets_file))

        is_v2 = self.luggage.params.format_version == 2
        if is_v2 and raw_rows and raw_rows[0] in (_RICH_CSV_HEADER, _RICH_CSV_HEADER_NO_NAME):
            secrets_to_add, names, pending_attachments = _import_rich_csv_rows(
                self.luggage, raw_rows[1:], attachments_dir)
            existing_secret_count = sum(1 for n in names if n in self.luggage.secrets)
            if existing_secret_count and not replace:
                if str(existing_secret_count) != prompt_toolkit.prompt(
                        f"About to overwrite {existing_secret_count} elements. Type "
                        f"{existing_secret_count} to confirm: "):
                    print("Typed text did not match. (Nothing was inserted nor overwriten)")
                    return False
            for name, secret in zip(names, secrets_to_add):
                self.luggage.secrets[name] = secret
            for secret_name, identity_index, att_name, att_type, file_path in pending_attachments:
                with open(file_path, "rb") as f:
                    content = f.read()
                self.luggage.set_secret_attachment(
                    secret_name, identity_index, att_name, att_type, content)
            return True

        rows = []
        for row_number, row in enumerate(raw_rows, start=1):
            if len(row) < 2:
                print(f"Warning: skipping malformed row {row_number} in {csv_path!r} "
                      f"(expected at least 2 columns, got {len(row)}).")
                continue
            rows.append((row[0], row[1]))

        secret_dict = dict(rows)
        existing_secret_count = sum(1 for n in secret_dict.keys() if n in self.luggage.secrets)
        if existing_secret_count and not replace:
            if str(existing_secret_count) != prompt_toolkit.prompt(
                    f"About to overwrite {existing_secret_count} elements. Type {existing_secret_count} to confirm: "):
                print("Typed text did not match. (Nothing was inserted nor overwriten)")
                return False
        for name, value in rows:
            self.luggage.secrets[name] = _v2_secret_from_csv_text(name, value) if is_v2 else value

    @autofire.method("esecrets", "es", category="secrets", surfaces="shell")
    def export_secret_csv(self, csv_path, force=False, attachments_dir=None, secret=None,
                          identities=None):
        """Export all secrets (or just one, see `secret`) into an unencrypted CSV file.

        format_version 1: unchanged - two columns, name and value.

        format_version 2: a richer shape (2026-10-13) - one row per (secret, identity), with
        a header row `secret_name,type_or_site,identity_index,fields_json,attachments_json,
        identity_name`,
        losslessly covering every identities/fields/attachments combination (no more "skipped,
        too rich to flatten" case - everything exports now). Attachment CONTENT is never
        embedded in the CSV; each attachment's bytes are written to their own file under
        attachments_dir, referenced by filename from attachments_json.

        :param force: if not truthy (the default), refuse to overwrite an existing file at
          csv_path. Pass true/--force to allow overwriting.
        :param attachments_dir: format_version 2 only. Where to save attachment files - a
          directory (created if missing, 0700) or the literal string "/dev/null" to
          explicitly discard attachment CONTENT (metadata - name/type - still appears in the
          CSV either way). Required (raises) if any secret actually has an attachment;
          ignored if none do.
        :param secret: export only this secret (its name or index).
        :param identities: with `secret`, export only these of its identities, given by name
          or username (comma-separated for several). format_version 2 only.
        """
        csv_path = os.path.expanduser(csv_path)
        only_secret = only_identities = None
        if secret is not None:
            try:
                only_secret = self.parse_secret_name_or_index(secret)
            except SecretNotFoundError:
                print(f"Secret {secret!r} not found. Nothing was exported.")
                return False
        if identities is not None:
            if only_secret is None:
                print("--identities needs --secret (which secret to take them from). "
                      "Nothing was exported.")
                return False
            if self.luggage.params.format_version != 2:
                print("--identities needs a format_version 2 luggage. Nothing was exported.")
                return False
            only_identities = [i.strip() for i in str(identities).split(",") if i.strip()]
            known = {label for ident in self.luggage.secrets[only_secret].identities
                     for label in (ident.name, ident.fields.get("user")) if label}
            missing = [i for i in only_identities if i not in known]
            if missing or not only_identities:
                print(f"No identity {missing or identities!r} in secret {only_secret!r} "
                      f"(has: {sorted(known)}). Nothing was exported.")
                return False
        if not parse_bool_flag(force) and os.path.exists(csv_path):
            print(f"{csv_path!r} already exists. Pass 'true' as the second argument (force) "
                  f"(--force on the command line) to overwrite. Nothing was exported.")
            return False
        is_v2 = self.luggage.params.format_version == 2
        if is_v2:
            try:
                rows_to_write = _export_rich_csv_rows(
                    self.luggage, attachments_dir, only_secret, only_identities)
            except ValueError as ex:
                print(f"{ex} Nothing was exported.")
                return False
            fd = os.open(csv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", newline="") as secrets_file:
                writer = csv.writer(secrets_file)
                writer.writerow(_RICH_CSV_HEADER)
                writer.writerows(rows_to_write)
            return True
        rows_to_write = [(n, v) for n, v in sorted(self.luggage.secrets.items())
                         if only_secret is None or n == only_secret]
        fd = os.open(csv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", newline="") as secrets_file:
            writer = csv.writer(secrets_file)
            for name, value in rows_to_write:
                writer.writerow([name, value])

    @autofire.method("srm", "rmsecret", category="secrets", surfaces="shell")
    def delete_secret(self, secret_key):
        """Delete a secret from the luggage given its name or its index."""
        del self.luggage.secrets[self.parse_secret_name_or_index(secret_key)]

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

    def _resolve_attachment_target(self, secret, identity):
        """(secret_name, identity_index) for the one-shot attachment commands, or None after
        printing a one-line reason. secret: a name or index; identity: None (the first), a
        1-based number, or an identity name / user field."""
        if self.luggage.params.format_version != 2:
            print("Attachments need a format_version 2 luggage.")
            return None
        try:
            secret_name = self.parse_secret_name_or_index(secret)
        except SecretNotFoundError as ex:
            print(f"{ex} Nothing was changed.")
            return None
        secret_obj = self.luggage.secrets[secret_name]
        if identity is None:
            return secret_name, 0
        index = self._pick_identity(secret_obj, str(identity))
        if index is None:
            print(f"Secret {secret_name!r} has no unambiguous identity {str(identity)!r} "
                  f"(use its 1-based number, name or user). Nothing was changed.")
            return None
        return secret_name, index

    @staticmethod
    def _pick_attachment(identity_obj, attachment: str):
        """The attachment name designated by a name or a 1-based number, or None."""
        return Main._pick_from(str(attachment), [a.name for a in identity_obj.attachments])

    @autofire.method("sattach", category="secrets", surfaces="shell")
    def attach_to_secret(self, secret, disk_file, identity=None, name=None, type=None,
                         replace=False):
        """Store a disk file as an attachment of an existing secret's identity.

        :param secret: the secret's name or index.
        :param disk_file: the file to attach.
        :param identity: which identity: its 1-based number, name or user (default: the first).
        :param name: the attachment's name (default: the file's basename).
        :param type: the attachment's type (default: file).
        :param replace: if not truthy (the default), refuse when an attachment with that name
          already exists on the identity. Pass true/--replace to replace it.
        """
        target = self._resolve_attachment_target(secret, identity)
        if target is None:
            return False
        secret_name, index = target
        disk_path = os.path.expanduser(disk_file)
        if not os.path.isfile(disk_path):
            print(f"{disk_path!r} is not a file. Nothing was attached.")
            return False
        att_name = name or os.path.basename(disk_path)
        att_type = type or "file"
        identity_obj = self.luggage.secrets[secret_name].identities[index]
        if (any(a.name == att_name for a in identity_obj.attachments)
                and not parse_bool_flag(replace)):
            print(f"Secret {secret_name!r} already has an attachment named {att_name!r}. Pass "
                  f"'true' as the last argument (--replace on the command line) to replace it. "
                  f"Nothing was attached.")
            return False
        _announce_import(disk_path)
        try:
            with open(disk_path, "rb") as f:
                data = f.read()
            self.luggage.set_secret_attachment(secret_name, index, att_name, att_type, data)
        except KeyboardInterrupt:
            print("\nAttaching cancelled; the identity is unchanged.")
            return False
        except OSError as ex:
            print(f"Could not read {disk_path!r}: {ex.strerror or ex}. Nothing was attached.")
            return False
        print(f"Attached {att_name!r} ({att_type}, {len(data)} bytes) to secret {secret_name!r}.")

    @staticmethod
    def _write_private_file(data: bytes, output_path: str, overwrite: bool) -> "str | None":
        """Write data to output_path with mode 0600, never leaving a partial file; without overwrite an existing
        path is refused. :return: None on success, else a one-line reason."""
        directory = os.path.dirname(os.path.abspath(output_path))
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".cl-extract-", dir=directory)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chmod(tmp_path, 0o600)
            if overwrite:
                os.replace(tmp_path, output_path)
            else:
                os.link(tmp_path, output_path)     # fails if the path appeared meanwhile, never overwrites
        except FileExistsError:
            return f"{output_path!r} already exists"
        except OSError as ex:
            return f"could not write {output_path!r}: {ex.strerror or ex}"
        finally:
            if tmp_path is not None and os.path.lexists(tmp_path):
                os.remove(tmp_path)
        return None

    @autofire.method("sextract", category="secrets", surfaces="shell")
    def extract_secret_attachment(self, secret, attachment=None, output_path=None, identity=None,
                                  force=False, attachments_dir=None):
        """Write a secret's attachments, decrypted, to disk (mode 0600). They stay in the luggage.

        Either ALL of them into a directory (attachments_dir: every identity unless one is given),
        named as they are stored; or one attachment, by name, to a file (attachment + output_path).

        :param secret: the secret's name or index.
        :param attachment: one attachment's name or 1-based number within the identity (single-file form).
        :param output_path: where to write that one attachment (single-file form).
        :param identity: which identity: its 1-based number, name or user (default: the first for a single
          attachment; every identity for attachments_dir).
        :param force: if not truthy (the default), refuse to overwrite an existing file.
          Pass true/--force to allow overwriting.
        :param attachments_dir: write ALL the secret's attachments into this directory (created if missing).
        """
        overwrite = parse_bool_flag(force)
        if attachments_dir is not None:
            if attachment is not None or output_path is not None:
                print("Give either --attachments-dir DIR (all attachments) or <attachment> <output_path> "
                      "(one), not both. Nothing was extracted.")
                return False
            if self.luggage.params.format_version != 2:
                print("Attachments need a format_version 2 luggage.")
                return False
            try:
                secret_name = self.parse_secret_name_or_index(secret)
            except SecretNotFoundError as ex:
                print(f"{ex} Nothing was extracted.")
                return False
            secret_obj = self.luggage.secrets[secret_name]
            if identity is None:
                indexes = list(range(len(secret_obj.identities)))
            else:
                one = self._pick_identity(secret_obj, str(identity))
                if one is None:
                    print(f"Secret {secret_name!r} has no unambiguous identity {str(identity)!r} "
                          f"(use its 1-based number, name or user). Nothing was extracted.")
                    return False
                indexes = [one]
            planned = []     # (identity index, attachment name, file name)
            for index in indexes:
                for att in secret_obj.identities[index].attachments:
                    planned.append((index, att.name, os.path.basename(att.name) or "attachment"))
            if not planned:
                print(f"Secret {secret_name!r} has no attachments. Nothing was extracted.")
                return False
            counts = collections.Counter(file_name for _i, _n, file_name in planned)
            planned = [(i, n, f if counts[f] == 1 else f"{i + 1}_{f}") for i, n, f in planned]
            directory = os.path.expanduser(attachments_dir)
            targets = [os.path.join(directory, f) for _i, _n, f in planned]
            existing = [t for t in targets if os.path.lexists(t)]
            if existing and not overwrite:
                print(f"Already exists: {', '.join(repr(t) for t in existing)}. Pass 'true' as the last argument "
                      f"(force) (--force on the command line) to overwrite. Nothing was extracted.")
                return False
            try:
                os.makedirs(directory, mode=0o700, exist_ok=True)
            except OSError as ex:
                print(f"Could not create {directory!r}: {ex.strerror or ex}. Nothing was extracted.")
                return False
            total = 0
            for (index, att_name, _f), target in zip(planned, targets):
                data = self.luggage.get_secret_attachment(secret_name, index, att_name)
                problem = self._write_private_file(data, target, overwrite)
                if problem:
                    print(f"Stopped: {problem}. {total} attachment(s) extracted before that.")
                    return False
                total += 1
            print(f"Extracted {total} attachment(s) of {secret_name!r} to {directory}.")
            return
        if attachment is None or output_path is None:
            print("Give --attachments-dir DIR (all attachments), or <attachment> <output_path> (one). "
                  "Nothing was extracted.")
            return False
        target = self._resolve_attachment_target(secret, identity)
        if target is None:
            return False
        secret_name, index = target
        identity_obj = self.luggage.secrets[secret_name].identities[index]
        att_name = self._pick_attachment(identity_obj, attachment)
        if att_name is None:
            print(f"Secret {secret_name!r} has no attachment {str(attachment)!r} on that "
                  f"identity. Nothing was extracted.")
            return False
        output_path = os.path.expanduser(output_path)
        if os.path.lexists(output_path) and not overwrite:
            print(f"{os.path.basename(output_path)!r} already exists at {output_path!r}. "
                  f"Pass 'true' as the last argument (force) (--force on the command line) "
                  f"to overwrite. Nothing was extracted.")
            return False
        data = self.luggage.get_secret_attachment(secret_name, index, att_name)
        problem = self._write_private_file(data, output_path, overwrite)
        if problem:
            print(f"{problem[0].upper() + problem[1:]}. Nothing was extracted.")
            return False
        print(f"Extracted {att_name!r} ({len(data)} bytes) to {output_path}.")

    @autofire.method("sdetach", category="secrets", surfaces="shell")
    def detach_secret_attachment(self, secret, attachment, identity=None, force=False):
        """Remove one attachment (and its stored content) from a secret's identity.

        :param secret: the secret's name or index.
        :param attachment: the attachment's name or 1-based number within the identity.
        :param identity: which identity: its 1-based number, name or user (default: the first).
        :param force: if truthy, do not ask for confirmation.
        """
        target = self._resolve_attachment_target(secret, identity)
        if target is None:
            return False
        secret_name, index = target
        identity_obj = self.luggage.secrets[secret_name].identities[index]
        att_name = self._pick_attachment(identity_obj, attachment)
        if att_name is None:
            print(f"Secret {secret_name!r} has no attachment {str(attachment)!r} on that "
                  f"identity. Nothing was removed.")
            return False
        if not parse_bool_flag(force) and prompt_toolkit.prompt(
                f"About to remove attachment {att_name!r} from secret {secret_name!r}. "
                f"Type 1 to confirm: ") != "1":
            print("Typed text did not match. (Nothing was removed)")
            return False
        self.luggage.remove_secret_attachment(secret_name, index, att_name)
        print(f"Removed attachment {att_name!r} from secret {secret_name!r}.")

    @autofire.method("secret-info", category="secrets", surfaces="shell", hidden=True)
    def secret_info(self):
        """Show how many secrets this Luggage holds and the total size of their values.

        Only counts and sizes are shown, never names or values."""
        if self.luggage.params.format_version == 2:
            # Values are model.Secret instances here, not plain strings - sized via their own
            # JSON serialization (the same bytes write_to_db would persist), still without
            # ever touching field VALUES for anything other than their encoded length.
            total_bytes = sum(len(json.dumps(secret.to_jsonable()).encode("utf-8"))
                              for secret in self.luggage.secrets.values())
        else:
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
        :param force: if not truthy (the default), refuse to overwrite an existing file at
          output_path. Pass true/--force to allow overwriting.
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

        :param width: optional maximum width of the image, in terminal cells (columns).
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
    def delete_node(self, virtual_path):
        """Delete virtual_path from the luggage's filesystem.
        If virtual_path is a directory, all descendents are deleted recursively.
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
            # and ROADMAP.md's structural privacy redesign. Summed via each file's own node
            # chain (JumboFile, if it needed more than one block) instead of the v1 query
            # below, which would silently match nothing (and so always report 0 bytes) here.
            for node in files:
                stored_bytes += self._v2_file_stored_bytes(node.token_id)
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

    def _v2_file_stored_bytes(self, item_id: str) -> int:
        """format_version 2 only: total on-disk (encrypted, block-padded) bytes for a file
        content item, for `file info`'s size total. item_id is a logical item id (see
        model.File's token_id/model.Attachment's item_id) resolved through the central
        index to a physical node id, then walked as a chain (JumboFile, for a file that
        needed more than one MAX_BLOCK_SIZE block) summing each real row's stored length -
        never the item_id used directly as a token_store row id, which would not exist."""
        cursor = self.luggage.db_conn.cursor()
        index = CentralIndex.read(cursor, self.luggage.master_aead, format_version=2)
        item = index.items.get(item_id)
        if item is None:
            return 0
        total = 0
        for node_id, _ in _walk_node_chain(cursor, self.luggage.master_aead, item["node_id"],
                                           format_version=2):
            row = cursor.execute("SELECT LENGTH(token) FROM token_store WHERE id=?",
                                 (node_id,)).fetchone()
            total += int(row[0]) if row and row[0] is not None else 0
        return total

    @autofire.method("key-pass", category="keyslots", surfaces="shell", hidden=True)
    def change_password(self) -> bool:
        """Change the luggage's passphrase.

        Also resets the kdf/argon2 settings to this cryptoluggage version's current
        strongest (Argon2id by default) regardless of what this Luggage used before - a
        routine passphrase change is also an opportunity to bring an old/weaker kdf up to
        today's best. If this Luggage is not yet at the latest format_version this
        cryptoluggage version supports, passwd now ALSO upgrades it there as part of the
        same action (a structural, one-way change - requires typing an explicit confirmation
        sentence first, separate from the passphrase itself). Only via this CLI command: the
        Python API's change_passphrase()/upgrade_format() stay two separate calls, each with
        their own existing constraints unchanged.

        :return: True if the passphrase (and, if applicable, the format) was actually
          changed; False if the command was aborted for any reason (declined confirmation,
          mismatched passphrases) - used by the one-shot `cl key pass` to report an
          accurate exit code; ignored by the interactive shell.
        """
        if not self._reauth_guard():
            return False
        # upgrade_format()'s only remaining target is 2 (the original format_version 2 was
        # removed 2026-10-10, and this redesign renumbered from 4 to 2 on 2026-10-13 - see
        # ROADMAP.md) - pinned explicitly here (not derived from
        # LuggageParams.current_format_version) so this stays correct even if that constant
        # ever changes again for an unrelated reason.
        best_format_version = 2
        needs_format_upgrade = self.luggage.params.format_version < best_format_version
        if needs_format_upgrade:
            confirm_text = "UPGRADE"
            _print_message_box(
                f"This Luggage is at format_version {self.luggage.params.format_version}; "
                f"changing its passphrase will also upgrade it to format_version "
                f"{_format_version_label(best_format_version)}.\n"
                "• A structural, one-way change (see ROADMAP.md: random node ids reshuffled on "
                "every write, decoy writes, an ML-DSA-87 identity, a structured secret model).\n"
                "• There is no downgrade path back.\n"
                "• A full backup is taken first regardless.",
                style=_BOX_VALUE_STYLE, title="Warning")
            typed = prompt_toolkit.prompt(
                f"Type exactly the following to proceed:\n{confirm_text}\n> ")
            if typed != confirm_text:
                print("Typed text did not match. Passphrase unchanged.")
                return False

        new_passphrase = getpass_bytes(prompt="New passphrase: ")
        confirm_passphrase = getpass_bytes(prompt="Repeat new passphrase: ")
        try:
            if new_passphrase != confirm_passphrase:
                print("Passwords do not match. Try again.")
                return False
            warn_if_weak_passphrase(new_passphrase)

            backup_path = self.luggage.path + ".bak"
            self.luggage.backup(backup_path, overwrite=True)
            print(f"Backed up the current luggage to {backup_path} before re-keying.")

            self.luggage.change_passphrase(new_passphrase)
            if needs_format_upgrade:
                # Re-derives from new_passphrase (already the Luggage's current passphrase,
                # set just above) rather than asking for it a second time - see docstring.
                # new_format_version passed explicitly (even though it happens to match
                # upgrade_format()'s own default right now) so this never silently drifts
                # out of sync with best_format_version above again.
                self.luggage.upgrade_format(new_passphrase, new_format_version=best_format_version)
                print(f"Passphrase changed and format upgraded to format_version "
                      f"{self.luggage.params.format_version} successfully.")
            else:
                print("Passphrase changed successfully.")
            # Re-keying rewrites every row anyway (and a full backup was just taken), so the
            # marginal cost of also compacting is small - unlike an ordinary single-secret
            # write, which is deliberately gated behind compact()'s automatic thresholds.
            self.luggage.compact(force=True)
            return True
        finally:
            zero_bytearray(new_passphrase)
            zero_bytearray(confirm_passphrase)

    @autofire.method("upgrade-format", category="luggage", surfaces="shell")
    def upgrade_format(self, kdf: str = None) -> bool:
        """Upgrade this Luggage's on-disk format in place.

        format_version 1 -> 2, keeping the same passphrase. Takes a backup first. This
        also gives the Luggage a random master key wrapped under an initial passphrase
        keyslot and an ML-DSA-87 identity, so `key list`/`key add --password`/`sign` work on it
        afterwards - one operation, nothing extra to run. Also resets kdf/argon2 settings to
        this cryptoluggage version's current strongest (Argon2id by default) regardless of what
        this Luggage used before - same reasoning as `key pass`. kdf="pbkdf2" is deprecated and
        refused (use the Python API's allow_pbkdf2=True if you specifically need it).

        :return: True if the format is at (or was just brought to) the latest supported
          format_version - includes the idempotent "already there, nothing to do" case, same
          convention as e.g. `git pull` already being up to date. False only if the command
          was actually aborted (wrong passphrase, invalid kdf) - used by the one-shot
          `cl luggage upgrade` to report an accurate exit code; ignored by the interactive
          shell.
        """
        if self.luggage.params.format_version != 1:
            print(f"This Luggage is already at format_version "
                  f"{self.luggage.params.format_version}; nothing to upgrade.")
            return True

        passphrase = getpass_bytes(prompt="Current passphrase: ")

        try:
            backup_path = self.luggage.path + ".bak"
            self.luggage.backup(backup_path, overwrite=True)
            print(f"Backed up the current luggage to {backup_path} before upgrading.")

            try:
                self.luggage.upgrade_format(passphrase, kdf=kdf)
            except cryptoluggage.BadPasswordOrCorruptedException:
                print("Cannot upgrade: incorrect passphrase. Nothing was changed.")
                return False
            except InvalidLuggageParamsError as ex:
                print(f"Cannot upgrade: {ex}")
                return False
            print(f"Luggage upgraded to format_version {self.luggage.params.format_version}.")
            # Same reasoning as key pass: the upgrade already rewrote every row and took a
            # backup, so compacting on top of it costs comparatively little.
            self.luggage.compact(force=True)
            return True
        finally:
            zero_bytearray(passphrase)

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
        :param force: if not truthy (the default), refuse to overwrite an existing file at
          dest_path. Pass true/--force to allow overwriting.
        """
        dest_path = os.path.expanduser(dest_path)
        if os.path.exists(dest_path) and not parse_bool_flag(force):
            print(f"{dest_path!r} already exists. Pass 'true' as the second argument (force) "
                  f"(--force on the command line) to overwrite. Nothing was backed up.")
            return False
        hardware = {}
        try:
            for slot in self.luggage.list_keyslots():
                if slot.get("type") in ("tpm2", "fido2"):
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
                ("hardware-key keyslot(s)", hardware.get("fido2"))) if n)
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
        result = self.luggage.compact(force=parse_bool_flag(force))
        if not result["compacted"]:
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
        none at all (run `luggage upgrade` to move it to format_version 2).

        Each slot's type and device fingerprint are decrypted with the master key here - they
        are never stored in the clear, so nobody who cannot already open this Luggage can tell
        which (or whose) keys are enrolled in it, or even what kind of key they are.

        DIFFICULTY is a conservative, ballpark ESTIMATED crack time (same seconds/hours/days/
        months/years/"the age of the universe" scale the strength bar uses while typing a
        passphrase) for ONLY this slot's own KDF cost, against an assumed reference
        passphrase (this project's own recommended strength, not the real one - unknowable
        after enrollment) - "-" for FIDO2/TPM, which have no KDF concept at all (see
        _format_slot_difficulty).

        :param identify: if true, also touch a connected FIDO2 key (one touch, a PIN prompt
          only if the key's own policy demands it) and say which keyslot it opens - the
          master-key-authenticated version of "is this physical device the one behind slot N",
          not a plaintext comparison.
        """
        try:
            slots = self.luggage.list_keyslots()
        except KeyslotError as ex:
            print(f"{ex}")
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
                no_auth: bool = False) -> bool:
        """Add a key: a password (a passphrase you type), a FIDO2 hardware security key (touch
        only, or touch + its PIN), or this machine's TPM.

        Step by step when no kind is given: asks for the kind, then (tpm only) its scope.
        Given directly (at most one), skips straight to that kind's own flow and its
        confirmations - e.g. `key add --tpm-machine` enrolls a machine-bound TPM key with no
        prompts beyond its own typed confirmation; `key add` alone is the full guided wizard.

        :param password: add a passphrase keyslot (`pass` is accepted as a short form).
        :param fido2_nopin: add a FIDO2 security key that opens with a touch only.
        :param fido2_pin: add a FIDO2 security key that opens with a touch and the key's PIN (the key must already have one).
        :param tpm_machine: add a TPM key bound to the firmware (PCR 0-3).
        :param tpm_os: add a TPM key bound to the boot chain (PCR 4,7).
        :param tpm_session: add a TPM key that works until the next reboot.
        :param no_auth: only with tpm_machine / tpm_os ("no extra key" opt-in): seals with PCR
          alone, no local auth-secret file at all - booting into the right PCR state is the
          only gate, nothing to lose/sync/leak. Refused for tpm_session (there is nothing that
          actually expires at reboot under PCR alone - see Tpm2Factor's own docstring) and for
          the other kinds.
        :return: True if a key was enrolled; False if aborted.
        """
        chosen = [name for name, on in (("--password", password), ("--fido2-nopin", fido2_nopin),
                                        ("--fido2-pin", fido2_pin),
                                        ("--tpm-machine", tpm_machine), ("--tpm-os", tpm_os),
                                        ("--tpm-session", tpm_session)) if on]
        if len(chosen) > 1:
            print(f"Give at most one kind of key, got {', '.join(chosen)}. "
                  "No keyslot was enrolled.")
            return False
        if no_auth and (password or fido2_nopin or fido2_pin or tpm_session):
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
                ("tpm", "this machine's TPM"),
                ("fido2-nopin", "a FIDO2 security key, touch only"),
                ("fido2-pin", "a FIDO2 security key, touch + its PIN")])
            if kind is None:
                return False
            if kind == "tpm":
                scope = self._ask_choice("Scope of the TPM key?", [
                    ("machine", "lapses if the firmware changes (PCR 0-3)"),
                    ("os", "lapses if the boot chain changes (PCR 4,7)"),
                    ("session", "works until the next reboot")])
                if scope is None:
                    return False
                if no_auth and scope == "session":
                    return self.add_key(tpm_session=True, no_auth=True)   # prints the refusal
                tpm_machine, tpm_os, tpm_session = (scope == "machine", scope == "os",
                                                    scope == "session")
            else:
                password = kind == "password"
                fido2_nopin, fido2_pin = kind == "fido2-nopin", kind == "fido2-pin"
        if password:
            return self.add_keyslot()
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
                print(f"{ex}")
                return False
            print(f"Enrolled keyslot {_short_slot_id(slot_id)}. It can now open this Luggage on its own.")
            return True
        finally:
            zero_bytearray(new_passphrase)
            zero_bytearray(confirm_passphrase)

    def _reauth_guard(self, exempt_slot_id: str = None) -> bool:
        """Broadened non-passphrase-session re-authentication guard (ROADMAP.md, restated
        generically from the original TPM-specific one and extended for FIDO2). Guards
        change_password and revoke_keyslot: from a session NOT opened via a passphrase,
        touching the passphrase slot (change_password always does) or revoking a keyslot
        other than the one that opened this session must re-prove something, so that
        someone at an unlocked, non-passphrase-authenticated desktop cannot silently
        replace the owner's passphrase or revoke their backup key.

        :param exempt_slot_id: the slot_id about to be revoked (None for change_password,
          which has no single target - it always touches the sole passphrase slot). No
          guard is needed if this is the slot that opened the CURRENT session - that factor
          was just proven, seconds ago, to open this Luggage.
        :return: True if the caller may proceed (already re-authenticated, or no guard
          applies); False if it should abort (a message has already been printed).
        """
        if not self.luggage.envelope_active:
            # format_version 1: no keyslots, no non-passphrase session possible - this guard
            # does not apply at all (change_password/revoke_keyslot's own format_version 1
            # handling is unaffected either way).
            return True
        if exempt_slot_id is not None and exempt_slot_id == self.luggage._unlocked_slot_id:
            return True
        if self.luggage._unlocked_slot_type == "passphrase":
            return True
        try:
            slots = self.luggage.list_keyslots()
        except KeyslotError:
            slots = []
        if any(slot.get("type") == "passphrase" for slot in slots):
            current_passphrase = getpass_bytes(
                prompt="Current passphrase (re-authentication required): ")
            try:
                verified = self.luggage.find_keyslot_for_factor(
                    PassphraseFactor(current_passphrase)) is not None
            finally:
                zero_bytearray(current_passphrase)
            if not verified:
                print("Incorrect passphrase - refusing.")
            return verified
        if self.luggage._unlocked_slot_type == "fido2":
            # Weaker than a full re-authentication under the touch-only policy (ROADMAP.md,
            # stated honestly there too): this proves the specific enrolled key is present
            # right now, not that a human re-entered a secret - a fresh Fido2Factor instance
            # is used rather than .forget()-ing the session's own factor, which this caller
            # never held a reference to in the first place (_master_key_from_keyslots
            # returns only the winning slot_type string - see its own docstring).
            try:
                session_slot = next((slot for slot in self.luggage.list_keyslots()
                                     if slot.get("slot_id") == self.luggage._unlocked_slot_id), {})
                matched = _find_fido2_slot(self.luggage, CliFido2Interaction(),
                                           prefer_pin=session_slot.get("uv") == "required")
            except (KeyslotError, Fido2NotAvailableError) as ex:
                print(f"Could not re-verify this session's FIDO2 key: {ex}")
                return False
            if matched != self.luggage._unlocked_slot_id:
                print("This session's FIDO2 key could not be re-verified just now (a "
                      "different key answered, or none did) - refusing.")
                return False
            return True
        # No passphrase slot exists, and this session's own factor type has no way to be
        # re-touched here (a future TPM slot needs no human input at all, so it would be
        # vacuous) - the typed tier-3 confirmation in revoke_keyslot is the only guard left.
        return True

    def _resolve_slot_id(self, text: str, slots: list = None) -> "str | None":
        """The full slot_id that text names: a full id, or a unique prefix of at least
        _MIN_SLOT_ID_PREFIX_CHARS characters (`key list` shows the first 6). None, after
        saying why, when there is no such keyslot or the prefix matches several."""
        if slots is None:
            try:
                slots = self.luggage.list_keyslots()
            except KeyslotError as ex:
                print(f"{ex}")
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
        # No passphrase/touch re-authentication here (owner's call, 2026-11-01): someone who lost
        # a passphrase must be able to clean up its keyslot from a TPM or FIDO2 session. The
        # typed confirmations below and the never-remove-the-last-slot rule still apply.
        try:
            slots = self.luggage.list_keyslots()
        except KeyslotError as ex:
            print(f"{ex}")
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
                    f"Type exactly the following to proceed:\n{confirm_text}\n> ")
                if typed != confirm_text:
                    print("Typed text did not match. Keyslot not revoked.")
                    return False
        try:
            self.luggage.revoke_keyslot(slot_id)
        except KeyslotError as ex:
            print(f"{ex}")
            return False
        print(f"Revoked keyslot {slot_id}.")
        return True

    @autofire.method("key-remove", category="keyslots", surfaces="shell", hidden=True)
    def remove_key(self, slot_id: str = None, force: bool = False) -> bool:
        """Remove a keyslot, so whatever it held no longer opens this Luggage.

        Without slot_id, every keyslot is listed and the slot_id is asked for (a slot_id
        already names its type unambiguously, so there is no need to pick a type first). All
        the safeguards of a keyslot removal apply (see `revoke_keyslot`): the last remaining
        keyslot can never be removed, removing down to only a session-scoped slot is refused,
        and removing down to no passphrase at all needs a typed confirmation (or force).

        :param slot_id: the slot to remove (see `key list`).
        :param force: skip the typed confirmation needed when this would leave the Luggage
          without a passphrase - for the one-shot command line, where no prompt is assumed.
        :return: True if the keyslot was removed; False if the command was aborted.
        """
        try:
            slots = self.luggage.list_keyslots()
        except KeyslotError as ex:
            print(f"{ex}")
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

    def trust_hw_key(self, confirm: bool = True, interaction=None, pin: bool = False) -> bool:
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
        :return: True if a keyslot was enrolled; False if the command was aborted.
        """
        if not self.luggage.envelope_active:
            print("This is a format_version 1 Luggage, so keyslots (including a FIDO2 one) "
                  "cannot be enrolled on it. Run `luggage upgrade` first.")
            return False
        interaction = interaction or CliFido2Interaction()
        factor = Fido2Factor(interaction=interaction, timeout_ms=DEFAULT_ENROLL_TIMEOUT_MS,
                             uv="required" if pin else "discouraged")
        try:
            info = factor.info()
        except Fido2NotAvailableError as ex:
            print(str(ex))
            return False
        except KeyslotError as ex:
            print(f"{ex}")
            hint = _fido2_udev_diagnostic()
            if hint:
                print(hint)
            return False
        if "hmac-secret" not in info.extensions:
            print("This device does not support the hmac-secret extension, which "
                  "cryptoluggage needs - it cannot be used as a FIDO2 keyslot.")
            return False
        if not info.options.get("rk"):
            print("This device does not support resident (discoverable) credentials, which "
                  "cryptoluggage needs - it cannot be used as a FIDO2 keyslot.")
            return False
        if pin and not info.options.get("clientPin"):
            print("This key has no PIN set, so it cannot be a fido2-pin key. Set one with "
                  "`ykman fido access change-pin` and try again (or use --fido2-nopin). "
                  "No keyslot was enrolled.")
            return False
        if not pin and info.options.get("alwaysUv"):
            print("This key enforces user verification (alwaysUv), so it cannot give a touch-only "
                  "slot. Use --fido2-pin, or turn alwaysUv off (`ykman fido config toggle-always-uv`). "
                  "No keyslot was enrolled.")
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
                f"Type exactly the following to proceed:\n{confirm_text}\n> ")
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
                  "the TPM) are not available on it. Run `luggage upgrade` first.")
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
                  f"{hello.get('detail', '(no detail)')}")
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
        if confirm:       # `cl create --tpm-*` asks its own, stronger HARDWARE confirmation instead
            _print_message_box(message, style=_BOX_VALUE_STYLE, title="Warning")
            typed = prompt_toolkit.prompt(
                f"Type exactly the following to proceed:\n{confirm_text}\n> ")
            if typed != confirm_text:
                print("Typed text did not match. No keyslot was enrolled.")
                return False

        try:
            slot_id = self.luggage.enroll_keyslot(factor)
        except KeyslotError as ex:
            print(f"{ex}")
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

    @autofire.method("tpm-info", category="keyslots", surfaces="shell", hidden=True)
    def tpm_status(self):
        """Report which TPM access route this machine currently has (read-only).

        Shows the route (daemon/direct/none) and basic broker/chip diagnostics. Needs no
        root and no luggage, and is useful right after a failed automatic TPM unlock."""
        print(_tpm_status_report())

    @autofire.method("sign", category="signing", surfaces="shell")
    def sign_data(self, file: str):
        """Sign a file's contents with this Luggage's ML-DSA-87 identity (format_version 2
        only - luggage_id itself is the verification public key).

        The message is the file's bytes. Stateless - see README. Prints the resulting record
        as JSON; save it yourself if you want to keep it (e.g. `sign data.bin` at the prompt).
        On the command line the record is the only thing written to stdout (the System info/
        Luggage info boxes and the passphrase prompt go to stderr), so
        `cl sign <luggage_path> <file> > record.json` saves exactly the record.

        `sign verify` is a subcommand: a file literally named `verify` is reached as `./verify`.
        :param file: path of the file to sign.
        :return: False (and a message) if this Luggage is not format_version 2; True on
          success.
        """
        message = self._read_file_bytes(file)
        if message is None:
            return False
        try:
            record = self.luggage.sign_identity(message)
        except InvalidLuggageParamsError as ex:
            print(str(ex))
            return False
        print(json.dumps(record, indent=2))
        return True

    @staticmethod
    def _read_file_bytes(path):
        try:
            with open(os.path.expanduser(path), "rb") as f:
                return f.read()
        except OSError as ex:
            print(f"Cannot read {path!r}: {ex.strerror or ex}.")
            return None

    @staticmethod
    def _read_record(path):
        try:
            with open(os.path.expanduser(path), "r") as f:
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

    @autofire.method("sign-export-identity", category="signing", surfaces="shell", hidden=True)
    def export_identity(self, output_file: str):
        """Export this Luggage's ML-DSA-87 identity public key (the hex value of its own
        luggage_id) to output_file, plain text, no passphrase re-check needed (this session
        is already open). This is what provisions a separate, low-trust verifier process/
        device - see `sign verify`'s --public-key-file.

        :param output_file: path to write the raw hex public key to.
        :return: False (and a message) if this Luggage is not format_version 2 (no ML-DSA-87
          identity to export); True on success.
        """
        if not self.luggage.params.luggage_id_is_identity_key:
            print("This Luggage has no ML-DSA-87 identity to export (not format_version 2).")
            return False
        try:
            with open(os.path.expanduser(output_file), "w") as f:
                f.write(self.luggage.params.luggage_id)
        except OSError as ex:
            print(f"Cannot write {output_file!r}: {ex.strerror or ex}.")
            return False
        print(f"Identity public key written to {output_file!r}.")
        return True

    @autofire.method("sign-verify", category="signing", surfaces="shell", hidden=True)
    def verify_identity(self, file: str, signature: str):
        """Verify an identity signature (from Luggage.sign_identity()) against THIS
        session's own open Luggage identity (self.luggage.params.luggage_id) - no
        passphrase needed for the key lookup itself (this session is already open).

        Unlike the one-shot CLI form (`cl sign verify`, meant for a separate, low-trust
        verifier process with no Luggage of its own), there is no --luggage-path/
        --public-key/--public-key-file override here: a session already has exactly one
        identity, so there is nothing to choose between.

        :param file: path of the file that was signed (its contents are the message).
        :param signature: path to the identity-signature record's JSON file.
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

    @autofire.method("passgen", category="util", surfaces="shell")
    def generate_password(self, length: int = 32, alphabet_type: str = "full"):
        """Generate and print a random password of given length and type.
        :param length: number of characters in the generated password.
        :param alphabet_type: Password alphabet, i.e., the characters allowed in it. Can be one of:
        'full' (all printable characters normally accepted by password fields
            - 80 characters, or about 6.32 bits of entropy),
        'alpha' (only letters and digits - 62 characters, or about 5.95 bits of entropy),
        'safe' (letters, digits, and "-_.~" - 66 characters, about 6.04 bits of entropy; stays
            selectable as one double-click-able "word" in most terminal emulators' default
            settings, unlike 'full's brackets/parens/quotes - see ROADMAP.md).
        """
        try:
            password = _generate_password(length=length, alphabet_type=alphabet_type)
        except ValueError as ex:
            print(str(ex))
            return False
        print(f"pass: {password}")

    @autofire.method("quit", "exit", category="util", surfaces="shell")
    def exit_luggage(self):
        """Close the current Luggage and exit."""
        # Explicit, rather than relying on Luggage.__del__ firing once every reference (this
        # Main included) goes out of scope: self.fire holds bound methods of self (registered
        # via autofire.method/expose - see __init__), which is a reference cycle back to this
        # Main and its Luggage - relying on refcounting alone would defer the actual close()/
        # file-unlock to the next cyclic GC pass instead of running it deterministically here,
        # same reasoning as SecretsDict/EncryptedFS's weakref back-references to Luggage.
        self.luggage.close()
        print("Bye")
        sys.exit(0)

    @autofire.method("util-info", category="util", surfaces="shell", hidden=True)
    def util_info(self, quiet: bool = False):
        """Show the System info box: this cryptoluggage's and its libraries' versions, and
        which hardware-key/TPM support this machine has. Needs no luggage.

        :param quiet: skip the PyPI lookup for the latest released versions (see `info`).
        """
        _print_box([("System info", _system_info_rows(check_updates=not parse_bool_flag(quiet)))])

    @autofire.method("help", category="util", surfaces="shell")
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
        if name in _TRAILING_TOKENS_REJOIN and len(args) > 1 and not any(
                a.startswith("--") for a in args):
            # Accept spaces in secret names unquoted (e.g. `scat my secret`) - autofire
            # itself doesn't support variadic args, so the trailing tokens are rejoined
            # into one here rather than in each command's own body.
            args = [" ".join(args)]
        return cmd.func(**cli_groups.bind_arguments(cmd, args))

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


def _try_fido2_open(expanded_path, legacy, no_fido2, force_fido2, accept_rollback=False,
                    fido2_device_index=None, interaction=None):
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
    if not cryptoluggage.Luggage.fido2_keyslots_present(expanded_path):  # gate 1
        return None
    interaction = interaction or CliFido2Interaction()
    factor = Fido2Factor(interaction=interaction, allow_low_pin_retries=force_fido2,
                         device_source=_fido2_device_source_for_index(fido2_device_index))
    try:
        factor.info()  # gate 2 (device enumeration/refusal lives in Fido2Factor itself)
    except Fido2NotAvailableError as ex:
        if force_fido2:
            print(str(ex))
            sys.exit(-1)
        return None
    except KeyslotError as ex:
        if force_fido2:
            print(str(ex))
            hint = _fido2_udev_diagnostic()
            if hint:
                print(hint)
            sys.exit(-1)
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
            fido2_device=factor.device())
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
        if os.environ.get("CRYPTOLUGGAGE_NO_TPM") == "1":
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
    if "tpm2_tools_version" in hello:
        lines.append(f"  tpm2-tools version: {hello.get('tpm2_tools_version')}")
    if "daemon_version" in hello:
        lines.append(f"  Daemon version: {hello.get('daemon_version')}")
    return "\n".join(lines)


def _cli_tpm_install(print_only: bool, uninstall: bool = False) -> None:
    """CLI-only (ROADMAP.md): installing a system service from inside an unlocked Luggage
    session is the wrong place for a consequential, privilege-escalating action."""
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
    script = units.build_install_script(user, group)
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
        f"• Create the files shown in the script below under {units.INSTALL_DIR}, "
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
    print("--- install script (this is exactly what will run, via sudo) ---")
    print(script)
    print("--- end of script ---\n")
    typed = prompt_toolkit.prompt(
        f"Type exactly the following to proceed:\n{units.INSTALL_CONFIRM_TEXT}\n> ")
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
    typed = prompt_toolkit.prompt(f"Type exactly the following to proceed:\n{confirm_text}\n> ")
    if typed != confirm_text:
        print("Typed text did not match. Nothing was uninstalled.")
        sys.exit(-1)
    bootstrap_argv = units.build_root_bootstrap(script)
    result = subprocess.run(bootstrap_argv, input=script.encode("utf-8"))
    sys.exit(result.returncode)


class _HardwareCreateFailed(Exception):
    pass


def _remove_failed_creation(path: str) -> None:
    """Delete a half-made Luggage file (and its .bak / sqlite side files), best effort."""
    for suffix in ("", ".bak", "-journal", "-wal", "-shm"):
        try:
            os.remove(path + suffix)
        except FileNotFoundError:
            pass
        except OSError as ex:
            print(f"Could not delete {path + suffix}: {ex}. Delete it by hand.")


def _create_hardware_only_luggage(create_path: str, keyslot: str, mode: "str | None",
                                  no_auth: bool):
    """`cl create <path> --fido2-nopin | --fido2-pin | --tpm-machine | --tpm-os`: a Luggage whose
    ONLY keyslot is a hardware one (for "fido", mode is "nopin" or "pin").

    The library always creates the first keyslot as a passphrase one, so: create with a random
    throw-away passphrase (never shown or stored), enroll the hardware keyslot through the very
    same Main.trust_hw_key / Main.add_tpm the interactive `key add` uses (their typed
    confirmations and touch/PIN interaction included), reopen the file with ONLY that factor to
    prove it works, and only then revoke the throw-away passphrase slot. Any failure at any step
    deletes the new file and exits non-zero, so no unopenable or half-made file is left behind.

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
    _print_message_box(
        f"NO passphrase: only {what} will open this Luggage.\n"
        f"• {access[0].upper() + access[1:]}.\n"
        f"• {lapse[0].upper() + lapse[1:]} means the data is gone for good.",
        style="", title="Warning")
    if keyslot == "fido":
        pass            # the touch is the confirmation: nothing is created until the key is touched (Ctrl-C to back out)
    else:
        confirm_text = "HARDWARE"
        typed = prompt_toolkit.prompt(f"Type exactly the following to proceed:\n{confirm_text}\n> ")
        if typed != confirm_text:
            print("Typed text did not match. Nothing was created.")
            sys.exit(-1)

    throwaway = bytearray(secrets.token_urlsafe(32).encode("ascii"))
    luggage = None
    try:
        try:
            luggage = cryptoluggage.Luggage.create_new(path=create_path, passphrase=throwaway)
        except FileExistsError as ex:
            print(str(ex))
            sys.exit(-1)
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
        _remove_failed_creation(create_path)
        reason = str(ex) if isinstance(ex, _HardwareCreateFailed) else (
            f"{type(ex).__name__}: {ex}" if str(ex) else type(ex).__name__)
        print(f"Hardware-only Luggage NOT created ({reason}). The new file was deleted.")
        sys.exit(-1)
    finally:
        zero_bytearray(throwaway)


def _open_luggage_or_exit(luggage_path, legacy=False, no_fido2=False, force_fido2=False,
                          fido2_device_index=None, no_tpm=False):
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
    if legacy:
        print("--legacy is not available directly from this CLI: it loads the Luggage's "
              "stored parameters through a restricted unpickler, which is never fully "
              "safe against a file tampered with by someone without the passphrase. Run "
              "it inside the sandboxed Docker tool instead:\n\n"
              "  container/legacy-migrate/migrate-legacy.sh "
              f"{luggage_path}\n\n"
              "That performs the same one-time migration (and needs your passphrase "
              "too), isolated in a network-disabled container so a worst-case exploit of "
              "the unpickler cannot reach anything beyond that one file.")
        sys.exit(-1)

    expanded_path = os.path.expanduser(luggage_path)
    no_tpm = no_tpm or os.environ.get("CRYPTOLUGGAGE_NO_TPM") == "1"
    # Luggage.tpm_keyslots_present is a read-only, no-lock, no-passphrase peek: a v1/missing/
    # corrupt file never reaches a TPM attempt, so behavior for those is exactly as before.
    try_tpm_first = not no_tpm and cryptoluggage.Luggage.tpm_keyslots_present(expanded_path)

    passphrase = None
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
                    try_fido2=False)
                working.unlocked()
            except cryptoluggage.BadPasswordOrCorruptedException as ex:
                # One line naming the reason (the factor's own last_error, carried on the
                # exception as factor_detail - never a raw traceback or raw tpm2-tools stderr).
                reason = getattr(ex, "factor_detail", None)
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
                                      fido2_device_index=fido2_device_index)
        if luggage is not None:
            return luggage
        automatic_kind = None
        public_counts = cryptoluggage.Luggage.public_keyslot_counts(expanded_path)
        if public_counts is not None and "passphrase" not in public_counts:
            # A hardware-only Luggage (`cl create --fido2 | --tpm-machine | --tpm-os`): there is no passphrase to
            # fall back to, so prompting for one could only fail after the user typed it.
            kinds = " or ".join(sorted("a FIDO2 security key" if k == "fido2"
                                       else "this machine's TPM" if k == "tpm2" else k
                                       for k in public_counts))
            _print_message_box(
                f"This Luggage has no passphrase: it opens only with {kinds}, and that did not work.\n"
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
                try_tpm=False)
            working.unlocked()
    except cryptoluggage.BadPasswordOrCorruptedException:
        print(f"Cannot open {luggage_path}. Is the password OK?")
        sys.exit(-1)
    except cryptoluggage.PossibleRollbackDetected as ex:
        print(str(ex))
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
    except FileNotFoundError:
        print(f"Luggage file {luggage_path!r} does not exist. "
              f"Use the 'create' command to create a new one.")
        sys.exit(-1)
    except InvalidLuggageParamsError as ex:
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
    ("util", "Util", 6),
]


def _register_categories(fire: autofire.AutoFire) -> None:
    for name, title, order in _CATEGORIES:
        fire.category(name, title=title, order=order)


# These commands used to take *args specifically to allow spaces in a secret name without
# shell-quoting (e.g. `scat my secret`); autofire doesn't support variadic params, so the
# interactive prompt loop rejoins any trailing tokens into one string itself before dispatch -
# see the loop in __main__().
_TRAILING_TOKENS_REJOIN = frozenset({"scat", "sprint", "sset", "srm", "rmsecret"})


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
    "attachments_dir": "directory on disk for attachment files.",
    "filter": "only show entries containing this text.",
    "prefix": "text a line must start with to be used (default: pass:).",
    "kdf": "key derivation function for the upgraded Luggage (default: this version's strongest).",
    "force": "skip the confirmation.",
    "replace": "replace what is already there instead of refusing.",
    "identity": "which identity: its 1-based number, name or user.",
    "identities": "identities to use, by name or username (comma-separated for several).",
    "attachment": "name or 1-based number of the attachment.",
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

# Sample values for the Example row of a card, per parameter name. A parameter with no entry
# here (or an option whose value has none) is left out of the example.
_PARAM_SAMPLES = {
    "luggage_path": "vault.lug", "secret_key": "github", "secret": "github", "new_name": "gitlab",
    "virtual_path": "/img/logo.png", "source_path": "/docs/a.txt", "target_path": "/archive",
    "output_path": "./logo.png", "disk_path": "./logo.png", "disk_file": "./key.pem",
    "csv_path": "secrets.csv", "dest_path": "backup.lug", "file": "./note.txt",
    "attachments_dir": "./attachments", "filter": "git", "prefix": "pass:",
    "identity": "1", "identities": "work", "attachment": "key.pem", "name": "key.pem",
    "type": "file", "width": "40", "length": "24", "alphabet_type": "safe",
    "slot_id": "a1b2c3",
}


def _command_arg_rows(cmd: "autofire.Command", surface: str, doc_rows: list,
                      with_resource: bool) -> list:
    """(label, description) for every argument AND option of cmd: on the command line the
    optional ones are labelled as the flags they are (`--width`), at the prompt by bare name.
    The description is the docstring `:param` text when there is one, else the standard text
    for that parameter name. Docstring entries naming no parameter are kept at the end."""
    docs = dict(doc_rows)
    params = (tuple(cmd.resource_params) if with_resource else ()) + tuple(cmd.params)
    rows = []
    for p in params:
        label = f"--{_kebab(p.name)}" if (surface == "cli" and not p.required) else p.name
        rows.append((label, docs.pop(p.name, None) or _PARAM_DESCRIPTIONS.get(p.name, "")))
    rows.extend(docs.items())
    return rows


def _example_from_usage(usage: str, takes_value) -> "str | None":
    """A copy-pasteable example line from a usage line: every `<name>` becomes its sample value
    and the first optional group (`[--width]`, `[--password | --fido2-nopin]`, `[width]`) its
    first alternative, with a sample value when the option takes one. takes_value(option
    name) says whether that option takes a value. None if a needed sample is missing."""
    optional = re.search(r"\[([^\[\]]*)\]", usage)
    required_part = re.sub(r"\s*\[[^\[\]]*\]", "", usage)
    missing = False

    def sample(match):
        nonlocal missing
        value = _PARAM_SAMPLES.get(match.group(1))
        missing = missing or value is None
        return value or ""

    line = re.sub(r"<(\w+)>", sample, required_part)
    if missing:
        return None
    if optional is not None:
        option = optional.group(1).split("|")[0].strip()
        bare = option.lstrip("-").replace("-", "_")
        if option.startswith("--"):
            value = _PARAM_SAMPLES.get(bare)
            if not takes_value(bare):
                line += " " + option
            elif value is not None:
                line += f" {option} {value}"
        elif takes_value(bare):                       # the prompt: a positional value
            if _PARAM_SAMPLES.get(bare) is not None:
                line += " " + _PARAM_SAMPLES[bare]
        else:                                         # the prompt: a flag word
            line += " --" + _kebab(bare)
    return " ".join(line.split())


def _print_command_help_box(name: str, summary: str, detail: str, usage: str,
                            arg_rows: list, example: str = None) -> None:
    """One command's `-h`/`--help`/`help <command>` card, boxed like cl info: Summary, the
    Description (the rest of the docstring, as short paragraphs), Usage, one row per argument
    and option, and an Example line - each group only when it has content, separated by a
    blank row. Shared by the cli_fire-driven and Main-registered commands (see
    _print_autofire_command_help) and the hand-written ones (open/create/info/tpm ... - see
    _print_argparse_command_help).

    Like every other screen in this family, the box title states how you got this exact card
    ("Syntax: cl help create", "Syntax: help key add"), not the bare command name - name is
    expected to already carry its own "cl "/"" surface prefix (see _print_help), which is
    stripped back off here only to rebuild the title; the real command line is still the
    Usage row below.

    A flag's help= text can be a full sentence - left un-wrapped here, since _print_box itself
    wraps a label or value onto continuation lines whenever the box would otherwise overflow
    the terminal (see _wrap_box_row)."""
    prefix = "cl " if name.startswith("cl ") else ""
    title = f"Syntax: {prefix}help {name[len(prefix):]}"
    groups = [[("Summary", summary)]] if summary else []
    paragraphs = [" ".join(par.split()) for par in re.split(r"\n\s*\n", detail or "") if par.strip()]
    if paragraphs:
        description = [("Description", paragraphs[0])]
        for paragraph in paragraphs[1:]:
            description += [_BOX_BLANK_ROW, ("", paragraph)]
        groups.append(description)
    groups.append([("Usage", usage)])
    if arg_rows:
        groups.append(list(arg_rows))
    if example:
        groups.append([("Example", example)])
    rows = []
    for index, group_rows in enumerate(groups):
        if index > 0:
            rows.append(_BOX_BLANK_ROW)
        rows.extend(group_rows)
    # subheader=None: unlike the group/overview screens (a literal list of commands under a
    # "Commands:"/"Subcommands:" sub-header), a single command's card has no such list.
    _print_box([(title, rows, None)])


def _print_argparse_command_help(parser: argparse.ArgumentParser, title: str = None) -> None:
    """--help for a hand-written subcommand (open/create/info/tpm ...), sourced directly
    from its own argparse parser - positional/optional names and each flag's help= text - so
    there is exactly one place each flag's description lives, not a separate copy to keep in
    sync. parser.description is used as the one-line summary. title replaces the parser's own
    name (an internal one for the grouped commands) in the box title and usage line."""
    positionals = [a for a in parser._actions if not a.option_strings]
    optionals = [a for a in parser._actions
                if a.option_strings and "-h" not in a.option_strings and a.help != argparse.SUPPRESS]
    usage_bits = [(f"[{a.dest}]" if a.nargs == "?" else f"<{a.dest}>") for a in positionals]
    usage_bits += [f"[{a.option_strings[-1]}]" for a in optionals]
    arg_rows = [(a.dest, a.help or _PARAM_DESCRIPTIONS.get(a.dest, "")) for a in positionals
                if a.help or a.dest in _PARAM_DESCRIPTIONS]
    arg_rows += [("/".join(a.option_strings), a.help or "") for a in optionals]
    name = title or parser.prog
    usage = (name + " " + " ".join(usage_bits)).strip()
    # Only the required part: a hand-written command's first option is not necessarily one to
    # suggest (open's is --legacy).
    required_usage = re.sub(r"\s*\[[^\[\]]*\]", "", usage)
    _print_command_help_box(name, parser.description or "", "", usage, arg_rows,
                            example=_example_from_usage(required_usage, lambda n: False))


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
                                 title: str = None, usage: str = None) -> None:
    """Card-style help for one autofire Command, built from its own summary/detail/params.
    prefix is "cl " on the command line (where a one-shot command also takes the luggage
    path first) and "" inside the prompt, where you just type the bare name."""
    surface = "cli" if prefix else "shell"
    if usage is None:
        head = [f"<{p.name}>" for p in cmd.resource_params if p.required]
        usage = f"{prefix}{cmd.name} " + " ".join(head + [_params_usage(cmd, surface)])
    usage = usage.strip()
    summary, full_detail = _summary_and_detail(cmd)
    detail, doc_rows = _split_docstring_params(full_detail)
    arg_rows = _command_arg_rows(cmd, surface, doc_rows, with_resource="<luggage_path>" in usage)
    value_params = {p.name for p in cmd.params if not p.is_flag}
    example = _example_from_usage(usage, lambda n: n in value_params)
    _print_command_help_box(title or prefix + "/".join(cmd.names), summary, detail, usage,
                            arg_rows, example=example)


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
    "open": "Open a Luggage (interactive prompt).",
    "create": "Create a new Luggage.",
    "info": "Inspect a Luggage or this machine, without opening it.",
    "help": "Every command group (-v expands them, or name one).",
}

# The four commands actually needed to get going, in the order a new user meets them - create
# a Luggage, open one again, check on one (or the machine) without opening it, ask for more.
_MAIN_COMMANDS_ORDER = ("create", "open", "info", "help")

# The everyday command groups shown on the welcome screen (the others are one `cl help` away).
_MAIN_GROUPS_ORDER = ("secret", "file", "sign")


def _main_rows() -> list:
    """The everyday commands and groups: what the bare `cl` screen and `cl help` list."""
    groups = {group.name: group for group in cli_groups.GROUPS}
    return ([(name, _CLI_HANDWRITTEN_TOPLEVEL[name]) for name in _MAIN_COMMANDS_ORDER]
            + [(name, groups[name].purpose[0].upper() + groups[name].purpose[1:]) for name in _MAIN_GROUPS_ORDER])


def _print_cli_welcome(error: str = None) -> None:
    """The top-level "there's nothing to run here" screen: the logo, then a small box - titled
    with the syntax itself, not a separate line above it - naming the four commands that are
    actually needed to get going. Shown for a bare `cl`, an unrecognized command, or a bad
    group/subcommand.

    :param error: the specific reason, if any (None for a bare `cl`) - printed first, above
      the logo, so it is not lost under it.
    """
    if error is not None:
        _print_message_box(error)
        print(flush=True)
    _print_logo()
    print(flush=True)
    _print_box([("Syntax: cl <command>", _main_rows())])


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
    then only its required arguments (never <luggage_path>, never options) - and a one-line summary; `-h` on a
    subcommand shows its full syntax and options. With full=True (`help -v`), every row is the complete,
    copy-paste-ready command line."""
    rows = []
    for sub in group.subs:
        if (surface == "shell" and not sub.shell) or (surface == "cli" and not sub.cli):
            continue
        usage = _sub_usage(sub, _sub_command(sub, fire, surface), surface)
        subcommand = " ".join(sub.path)
        if not full:
            needed = [w for w in re.findall(r"<[^<>]+>", usage or "") if w != "<luggage_path>"]
            subcommand = subcommand or (f"cl {group.name}" if surface == "cli" else group.name)
            label = [(_BOX_LABEL_STYLE, subcommand),
                     (_BOX_LABEL_PLAIN_STYLE, (" " + " ".join(needed)) if needed else "")]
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
    title = (f"Syntax: {prefix}help {group.name} <subcommand>" if via_help else
             f"Syntax: {prefix}{group.name} <subcommand>")
    heading = "Subcommands:" if full else "Subcommands (add -h to one for its full syntax and options):"
    return (title, rows, heading)


def _top_level_shortcuts(fire: autofire.AutoFire, surface: str) -> list:
    rows = []
    names = [tuple(n.split("/")) for n in (["open", "create", "info", "help"] if surface == "cli"
                                          else [])]
    for cmd in fire.commands(surface=surface):
        if not cli_groups.is_hidden(cmd):
            names.append(cmd.names)
    for group_names in names:
        equivalent = next((e for e in map(_top_level_group_equivalent, group_names) if e), None)
        rows.append(("/".join(group_names),
                     f"= {equivalent}" if equivalent and equivalent not in group_names
                     else "the `sign` group's own command"))
    return rows


def _print_group_section(group: "cli_groups.Group", fire: autofire.AutoFire,
                         surface: str, via_help: bool = True) -> None:
    """One group's own screen (`cl help key`, `key` alone, `key -h`, ...): a single box,
    self-contained - its title already states the syntax for getting more detail on any one
    of its rows (`Syntax: cl help key <subcommand>`, or `Syntax: cl key <subcommand> -h` when
    reached via a bare group name/`-h` rather than the `help` command itself - see
    _group_section), and every row is copy-paste-ready to actually run - so nothing is
    printed outside the box."""
    _print_box([_group_section(group, fire, surface, via_help=via_help)])
    print(flush=True)


def _print_overview(fire: autofire.AutoFire, surface: str, verbose: bool) -> None:
    if verbose:
        sections = [_group_section(g, fire, surface, full=True) for g in cli_groups.GROUPS]
        sections.append(("Top-level shortcuts", _top_level_shortcuts(fire, surface)))
        _print_box(sections)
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
    title = f"Syntax: {prefix}help <command>"
    # On the command line: the same everyday set as the bare `cl` screen (`help -v`, or `help <group>`, for the
    # rest); at the prompt, where create/open do not exist, the groups.
    rows = _main_rows() if surface == "cli" else [(g.name, g.purpose) for g in cli_groups.GROUPS]
    _print_box([(title, rows)])
    print(flush=True)


def _top_level_group_equivalent(name: str) -> "str | None":
    for group in cli_groups.GROUPS:
        for sub in group.subs:
            if name in sub.top_level:
                if group.name == name and not sub.path:
                    continue
                return f"{group.name} {' '.join(sub.path)}".strip()
    return None


def _print_help(surface: str, words, verbose: bool = False, fire: autofire.AutoFire = None,
                invocation_parsers: dict = None, via_help: bool = True, logo: bool = True) -> None:
    """Help for both surfaces. No words: the group overview (verbose: expanded). One group
    name: that group's section. `<group> <subcommand>` or a top-level command name: one
    command's card. Raises autofire.UnknownCommandError / cli_groups.GroupError for a word
    that names nothing.

    :param via_help: whether this call came from the user actually typing `help`/`-h` on
      `help` itself, as opposed to a bare group name or a trailing `-h` after some other
      command - only affects a group section's own title wording (see _group_section).
    :param logo: whether the command-line screens open with the logo (False under an error box)."""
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
        _print_logo()
        print(flush=True)
    if not words:
        _print_overview(fire, surface, verbose)
        return
    first = words[0]
    if first in cli_groups.GROUP_BY_NAME:
        group = cli_groups.GROUP_BY_NAME[first]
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
                _print_argparse_command_help(parsers[name], title=title)
                return
            _print_command_help_box(title, sub.summary, "",
                                    f"{title} {sub.usage_cli or ''}".strip(), [])
            return
        if cmd is None:
            raise autofire.UnknownCommandError(" ".join(words))
        usage_words = _sub_usage(sub, cmd, surface)
        if surface == "cli" and not sub.machine_level:
            usage_words = " ".join(w for w in ["<luggage_path>", usage_words] if w)
        _print_autofire_command_help(
            cmd, prefix=prefix, title=title, usage=f"{title} {usage_words}".strip())
        return
    cmd = _find_command(fire, first, surface)
    if cmd is not None and not cli_groups.is_hidden(cmd):
        _print_autofire_command_help(cmd, prefix=prefix)
        return
    if surface == "cli" and first in _CLI_HANDWRITTEN_TOPLEVEL:
        if first == "help":
            _print_command_help_box(
                "cl help", _CLI_HANDWRITTEN_TOPLEVEL["help"], "",
                "cl help [<group>|<command>] [-v]", [])
            return
        parsers = invocation_parsers or _build_invocation_parser()[1]
        _print_argparse_command_help(parsers[first])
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
    import fcntl, struct, termios
    for fd in (1, 0, 2):
        try:
            rows, cols, x_pixels, y_pixels = struct.unpack(
                "HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8))
        except (OSError, ImportError):
            continue
        if rows and cols:
            return rows, cols, x_pixels, y_pixels
    return None


# The one-shot commands whose stdout is a document meant to be redirected or piped (`cl sign
# <luggage_path> <file> > record.json`): everything the open path prints ahead of it - the
# System info banner, the Luggage info box, "Trying the TPM..." and the rest - goes to
# stderr instead, so stdout holds exactly the command's own output. On a terminal both
# streams land in the same place and nothing looks different.
_DATA_STDOUT_METHODS = frozenset({"sign_data", "cat_file"})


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


# Main methods that get a one-shot twin. (print_info/`info`, `help`, `quit`, `util-info` and
# the machine-level tpm ... commands are not luggage-resource commands.)
_CLI_WRAPPED_METHODS = (
    "print_secret", "print_secret_qr", "write_secret", "list_secrets", "import_secret_csv",
    "export_secret_csv", "delete_secret", "rename_secret", "secret_info",
    "attach_to_secret", "extract_secret_attachment", "detach_secret_attachment",
    "print_tree", "print_file_list", "cat_file", "icat_file", "extract_file_or_dir", "insert_file_or_dir", "move",
    "delete_node", "file_info",
    "upgrade_format", "check_luggage", "backup_luggage",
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


@cli_fire.command("passgen", category="util", surfaces="cli", result=_exit_code_lenient)
def _cli_passgen(length=32, alphabet_type="full"):
    """Generate and print a random password of given length and type.

    :param length: number of characters in the generated password.
    :param alphabet_type: 'full' (all printable characters normally accepted by password
      fields), 'alpha' (only letters and digits), or 'safe' (letters, digits and "-_.~" -
      double-click-selectable in most terminals, see `cl passgen -h`).
    """
    return Main.generate_password(None, length=length, alphabet_type=alphabet_type)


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
        help="One-time migration for a Luggage created with cryptoluggage < 3.1.0. Not "
             "available directly here (unpickling attacker-influenced bytes is never fully "
             "safe on the host) - see container/legacy-migrate/ to run it sandboxed instead.")
    open_parser.add_argument(
        "--no-fido2", action="store_true", default=False, dest="no_fido2",
        help="Never try an enrolled FIDO2 keyslot automatically - go straight to the "
             "passphrase prompt. Same effect as CRYPTOLUGGAGE_NO_FIDO2=1.")
    open_parser.add_argument(
        "--fido2", action="store_true", default=False, dest="force_fido2",
        help="Try the FIDO2 attempt even if the PIN-retry-budget gate would otherwise skip "
             "it automatically (a key close to a PIN lockout) - an explicit ask, so a "
             "missing/ambiguous device is reported and this exits, rather than silently "
             "falling back to the passphrase prompt.")
    open_parser.add_argument(
        "--fido2-device", type=int, default=None, dest="fido2_device_index", metavar="INDEX",
        help="With more than one FIDO2 security key connected, use the INDEX-th one "
             "(0-based, in enumeration order) instead of refusing.")
    open_parser.add_argument(
        "--no-tpm", action="store_true", default=False, dest="no_tpm",
        help="Never attempt an enrolled TPM keyslot automatically - go straight to the "
             "passphrase prompt. Same effect as setting CRYPTOLUGGAGE_NO_TPM=1.")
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
        "--fido2-nopin", action="store_true", default=False, dest="fido2_nopin",
        help="No passphrase: the only keyslot is a FIDO2 security key, opened by a touch only. Asks for no typed word (the touch confirms); a lost or reset key loses the data for good.")
    hardware_only.add_argument(
        "--fido2-pin", action="store_true", default=False, dest="fido2_pin",
        help="No passphrase: the only keyslot is a FIDO2 security key, opened by a touch and its PIN (the key must already have a PIN). Asks for no typed word (the touch confirms); a lost or reset key loses the data for good.")
    hardware_only.add_argument(
        "--fido2", action="store_true", default=False, dest="fido2_removed", help=argparse.SUPPRESS)
    hardware_only.add_argument(
        "--tpm-machine", action="store_true", default=False, dest="tpm_machine",
        help="No passphrase: the only keyslot is this machine's TPM, bound to the firmware (PCR 0-3). Asks for a typed HARDWARE; a TPM reset or firmware change loses the data for good.")
    hardware_only.add_argument(
        "--tpm-os", action="store_true", default=False, dest="tpm_os",
        help="No passphrase: the only keyslot is this machine's TPM, bound to the boot chain (PCR 4,7). Asks for a typed HARDWARE; a TPM reset or bootloader/Secure Boot change loses the data for good.")
    info_parser = invocation_subparsers.add_parser(
        "info",
        description="Show information about a Luggage (or this machine) without opening it.")
    info_parser.add_argument("luggage_path", nargs="?", default=None)
    info_parser.add_argument(
        "--json", action="store_true", default=False,
        help="Print machine-readable JSON instead of a table - only the Luggage's own "
             "public information, without the currently-running cryptoluggage version the "
             "table view also shows for convenience.")
    info_parser.add_argument(
        "--check", action="store_true", default=False,
        help="format_version >= 2 only: also verify this machine's local rollback-detector "
             "record against this Luggage's current state, shown as the Rollback check row's "
             "valid/not present/invalid. Requires the passphrase (prompted) - cl info never "
             "asks for one otherwise, so this is opt-in and, unlike a regular open, never "
             "writes to the local record.")
    info_parser.add_argument(
        "-q", "--quiet", action="store_true", default=False, dest="quiet",
        help="Skip querying PyPI for the latest released cryptoluggage/cryptography versions. "
             "By default cl info always checks (results are cached for the rest of the "
             "calendar day - see README - so this is normally a fast, local lookup, not a "
             "fresh network call every time), coloring those rows OK/WARN accordingly and "
             "degrading to 'unknown' (not an error) if offline or PyPI is unreachable. The "
             "only case where cl info touches the network at all.")

    sign_export_identity_parser = invocation_subparsers.add_parser(
        "sign-export-identity", prog="cl sign export-identity",
        description="Export a format_version 2 Luggage's ML-DSA-87 identity public key to "
                    "a file. No passphrase needed - reads only the plaintext params row, "
                    "like `cl info`.")
    sign_export_identity_parser.add_argument("luggage_path")
    sign_export_identity_parser.add_argument("output_file")

    sign_verify_parser = invocation_subparsers.add_parser(
        "sign-verify", prog="cl sign verify",
        description="Verify an identity signature (from Luggage.sign_identity()) using "
                    "only a public key - no passphrase, no Luggage file needed at all for "
                    "--public-key/--public-key-file.")
    sign_verify_parser.add_argument("file")
    sign_verify_parser.add_argument("signature")
    sign_verify_parser.add_argument(
        "--luggage-path", default=None, dest="luggage_path",
        help="Read the public key from another Luggage's plaintext params (no passphrase).")
    sign_verify_parser.add_argument(
        "--public-key", default=None, dest="public_key",
        help="A bare 5184-hex-char ML-DSA-87 public key string.")
    sign_verify_parser.add_argument(
        "--public-key-file", default=None, dest="public_key_file",
        help="Path to a file holding that same bare hex string (see sign export-identity).")

    tpm_install_parser = invocation_subparsers.add_parser(
        "tpm-install", prog="cl tpm install",
        description="Install cryptoluggage-tpmd, the TPM access-broker system service "
                    "(see 'TPM keyslot' in the README). Generates and, unless --print-only, "
                    "runs a root-privileged install script after an explicit typed "
                    "confirmation. Never touches this machine without that confirmation.")
    tpm_install_parser.add_argument(
        "--print-only", action="store_true", default=False, dest="print_only",
        help="Print the install script and do nothing else - for manual review/adaptation, "
             "or on a non-Debian/non-systemd system (which this refuses to auto-run on).")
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
        help="Print the uninstall script and do nothing else.")
    autofire.raise_usage_errors(invocation_parser)
    return invocation_parser, {
        "open": open_parser, "create": create_parser, "info": info_parser,
        "sign-export-identity": sign_export_identity_parser,
        "sign-verify": sign_verify_parser,
        "tpm-install": tpm_install_parser, "tpm-info": tpm_status_parser,
        "tpm-uninstall": tpm_uninstall_parser,
    }


_HANDWRITTEN_TOPLEVEL_NAMES = frozenset({"open", "create", "info", "help"})


def _command_words(tokens) -> list:
    """The command words of a token list, for messages: ["tpm", "install"] for a grouped line
    (["key", "tpm", "info"] for a sub-subcommand), or just the first word."""
    resolution = cli_groups.resolve(tokens, "shell")
    if resolution.kind == "command" and resolution.sub.path:
        return [resolution.group.name, *resolution.sub.path]
    return [tokens[0]]


def _usage_error_title_and_body(message: str) -> tuple:
    """(what went wrong in a few words, one body line) for the text of an argparse error."""
    required = re.match(r"the following arguments are required: (.*)", message)
    if required:
        return "missing arguments", f"Missing: {required.group(1)}."
    unrecognized = re.match(r"unrecognized arguments: (.*)", message)
    if unrecognized:
        items = unrecognized.group(1).split()
        if all(item.startswith("-") for item in items):
            return "unknown option", f"Unknown option: {' '.join(items)}."
        if not any(item.startswith("-") for item in items):
            return "too many arguments", f"Unexpected: {' '.join(items)}."
        return "unexpected arguments", f"Unexpected: {' '.join(items)}."
    return "invalid arguments", message[:1].upper() + message[1:].rstrip(".") + "."


def _exit_with_usage_error(words, message: str) -> None:
    """A command run with missing, extra or unknown arguments: a styled error box naming the
    command and what is wrong, then that command's help card (no raw argparse text), and the
    same exit status argparse used, 2."""
    what, body = _usage_error_title_and_body(message)
    sys.stdout.flush()
    _print_message_box(body, title=f"cl {' '.join(words)}: {what}")
    try:
        _print_help("cli", list(words), via_help=False, logo=False)
    except (autofire.UnknownCommandError, cli_groups.GroupError):
        pass
    sys.exit(2)


def _run_help_or_exit(words, verbose: bool, via_help: bool = True) -> None:
    try:
        _print_help("cli", words, verbose=verbose, via_help=via_help)
    except (autofire.UnknownCommandError, cli_groups.GroupError) as ex:
        _print_message_box(f"{ex} Run `cl help` to see the command groups.")
        sys.exit(1)
    sys.exit(0)


def __main__():
    # A truncated --help (`--he`, `--hel`) is still a request for help: without this it fell through to
    # argparse's plain, unboxed usage text (argparse accepts unique abbreviations).
    argv = ["--help" if (a.startswith("--he") and "--help".startswith(a)) else a for a in sys.argv[1:]]
    # `cl` with nothing, `cl -h/--help [-v]`, `cl help ...`, `cl <group>` and `-h` after any
    # command show boxes only: no System info banner, no luggage opened.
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
    if resolution.kind == "command" and resolution.sub.command == "util-info" and any(
            not a.startswith("-") for a in args):
        _print_message_box("`util info` takes no luggage path; use `luggage info <path>`.")
        sys.exit(2)

    # System info first, on every command - except the info family (`info`, `luggage info`,
    # `util info`) and the two no-session identity commands below (same reasoning: no
    # passphrase, no open Luggage, stay clean/quiet by design), which print their own output
    # only. For a command whose stdout is a document (`cl sign ... > record.json`) the
    # banner goes to stderr, like the boxes its resource prints (see
    # _open_luggage_resource_boxes_to_stderr).
    banner_printed = name not in ("info", "sign-export-identity", "sign-verify")
    cli_command = next((cmd for cmd in cli_fire.commands(surface="cli") if name in cmd.names), None)
    banner_to_stderr = (cli_command is not None
                        and cli_command.resource is _open_luggage_resource_boxes_to_stderr)
    if name in ("open", "create") or (name == "info" and "--json" not in args):
        # The logo on top, then everything else exactly as before it (open/create: System
        # info banner, opening/creating the Luggage, its info box, then the interactive
        # prompt; info: its own System info / Luggage info box(es), also under `luggage
        # info`/`util info`). --json must stay pure JSON on stdout, so it skips the logo too.
        _print_logo()
        print(flush=True)
    if banner_printed:
        with contextlib.redirect_stdout(sys.stderr) if banner_to_stderr else contextlib.nullcontext():
            _print_system_banner()
    if cli_command is not None:
        try:
            exit_code = cli_fire.run_cli([name, *args], prog="cl")
        except autofire.UsageError as ex:
            _exit_with_usage_error(words, ex.message)
        sys.exit(exit_code)

    invocation_parser, _ = _build_invocation_parser()
    try:
        options = invocation_parser.parse_args([name, *args])
    except autofire.UsageError as ex:
        _exit_with_usage_error(words, ex.message)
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
        if os.path.exists(create_path):
            print(f"Luggage file {create_path} already exists. Refusing to overwrite it - "
                  f"delete it manually first if you want to proceed.")
            sys.exit(-1)
        if options.fido2_removed:
            print(_FIDO2_REMOVED_MESSAGE)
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
            passphrase = getpass_bytes("Passphrase: ")
            print_strength_bar(passphrase)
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
                    luggage = cryptoluggage.Luggage.create_new(
                        path=create_path, passphrase=passphrase)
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
        if options.luggage_path is None:
            print_luggage_info(None, as_json=options.json, check_updates=not options.quiet)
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
            passphrase = getpass_bytes("Passphrase: ")
            try:
                luggage = cryptoluggage.Luggage(
                    path=os.path.expanduser(options.luggage_path),
                    passphrase=passphrase,
                    update_rollback_detector=False)
                try:
                    info["rollback_check"] = luggage.check_rollback_detector()
                    info["secret_count"] = len(luggage.secrets)
                    info["keyslot_counts"] = _keyslot_counts(luggage)
                    info["master_key_length_bytes"] = len(luggage._raw_master_key_bytes())
                    info["file_row_count"] = _authenticated_file_count(luggage)
                finally:
                    luggage.close()
            except cryptoluggage.BadPasswordOrCorruptedException:
                print(f"Cannot check {options.luggage_path}. Is the password OK?")
                sys.exit(-1)
            finally:
                zero_bytearray(passphrase)
        print_luggage_info(info, as_json=options.json, check_updates=not options.quiet)
        sys.exit(1 if ("error" in info or "params_error" in info) else 0)
    elif options.command == "sign-export-identity":
        # No passphrase, no open Luggage - reads only the plaintext params row, exactly
        # like `cl info` does (see Luggage.inspect()).
        try:
            info = cryptoluggage.Luggage.inspect(os.path.expanduser(options.luggage_path))
        except FileNotFoundError as ex:
            print(str(ex))
            sys.exit(-1)
        luggage_id = info.get("luggage_id")
        if not luggage_id or len(luggage_id) != 5184:
            print(f"{options.luggage_path!r} has no ML-DSA-87 identity to export (not "
                 f"format_version 2, or this Luggage predates luggage_id).")
            sys.exit(-1)
        try:
            with open(os.path.expanduser(options.output_file), "w") as f:
                f.write(luggage_id)
        except OSError as ex:
            print(f"Cannot write {options.output_file!r}: {ex.strerror or ex}.")
            sys.exit(-1)
        print(f"Identity public key written to {options.output_file!r}.")
        sys.exit(0)
    elif options.command == "sign-verify":
        # Deliberately NOT dispatched through the normal open-session machinery (unlike
        # `sign`): no passphrase prompt, no Luggage file required at all for
        # --public-key/--public-key-file - see _read_identity_public_key_hex.
        message = Main._read_file_bytes(options.file)
        record = Main._read_record(options.signature)
        if message is None or record is None:
            sys.exit(-1)
        try:
            public_key_hex = _read_identity_public_key_hex(
                luggage_path=options.luggage_path, public_key=options.public_key,
                public_key_file=options.public_key_file)
        except ValueError as ex:
            print(str(ex))
            sys.exit(-1)
        if cryptoluggage.verify_identity_signature(public_key_hex, message, record):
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
    else:
        raise RuntimeError(f"Unrecognized command {options.command}")
    del options

    index = 0
    speed = 1
    session = prompt_toolkit.PromptSession()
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
        main.exit_luggage()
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

            commands = shlex.split(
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
        _print_message_box(
            f"Unrecognized command {ex.name or name!r}. Type 'help' to see available commands.")
    except cli_groups.GroupError as ex:
        _print_message_box(f"{ex} Type 'help {group_word}' to see the group.")
    except autofire.SurfaceError:
        # Unreachable today (every command self.fire holds is registered surfaces="shell") -
        # kept for the same reason autofire itself raises a distinct type for it: a future
        # command added to this registry without surfaces="shell" should fail with a clear
        # message, not a KeyError/TypeError.
        _print_message_box(f"Command {name!r} is not available in the interactive shell.")
    except autofire.ArgumentError as ex:
        _print_message_box(
            f"Invalid parameters for command {name!r}: {ex}\nType 'help {name}' to see usage.")
    except SecretNotFoundError as ex:
        _print_message_box(f"Secret {ex.secret_name!r} not found.")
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
        _print_message_box(f"Command {name!r} failed: {type(ex).__name__}: {ex}")
        if os.environ.get("CRYPTOLUGGAGE_DEBUG") == "1":
            traceback.print_exc()


if __name__ == '__main__':
    __main__()
