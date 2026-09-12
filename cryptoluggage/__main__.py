#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cryptoluggage's entry point
"""

import argparse
import collections
import csv
import getpass
import inspect
import json
import os
import platform
import prompt_toolkit
import prompt_toolkit.auto_suggest
from prompt_toolkit import print_formatted_text
import qrcode
import re
import secrets
import shlex
import shutil
import socket
import string
import sys
import textwrap
import threading
import time
import urllib.error
import urllib.request

from packaging.version import InvalidVersion
from packaging.version import parse as parse_version

import cryptography
import cryptoluggage
from cryptoluggage.luggage import (BadPathException, OverwriteRefuseError,
                                   InvalidLuggageParamsError, LuggageParams)


def parse_bool_flag(value) -> bool:
    """Interpret a CLI-provided value as a boolean flag (e.g. for a force/overwrite option)."""
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "y", "force", "--force")


def _format_size_human(num_bytes: int) -> str:
    """Return a human-readable size string like '12.0 KiB' for num_bytes (binary/IEC units).
    """
    size = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if size < 1024 or unit == "PiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


# PyPI JSON API lookup timeout for -v - short, since this is a "nice to have"
# check a caller explicitly opted into, not something cl info should ever hang or feel slow
# waiting on. Any failure (offline, timeout, PyPI down, unexpected response shape) degrades
# to "unknown", never an error - see _fetch_latest_pypi_version.
_PYPI_VERSION_CHECK_TIMEOUT_SECONDS = 2.0


def _fetch_latest_pypi_version(package_name: str) -> str:
    """Best-effort lookup of package_name's latest released version on PyPI. Returns None
    on ANY failure (offline, timeout, non-200, unexpected JSON shape) - never raises, since
    this is only ever used for a purely informational, opt-in display (-v), not
    anything cl info's correctness depends on."""
    try:
        with urllib.request.urlopen(
                f"https://pypi.org/pypi/{package_name}/json",
                timeout=_PYPI_VERSION_CHECK_TIMEOUT_SECONDS) as response:
            data = json.loads(response.read().decode("utf-8"))
        return data["info"]["version"]
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, TypeError):
        return None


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
    for label, installed, package_name in (
            ("cryptoluggage version", cryptoluggage.__version__, "cryptoluggage"),
            ("cryptography version", cryptography.__version__, "cryptography")):
        if not check_updates:
            rows.append((label, installed))
            continue
        latest = _fetch_latest_pypi_version(package_name)
        if latest is None:
            rows.append((label, f"{installed} (latest: unknown - offline?)"))
            continue
        if installed == latest:
            rows.append((label, f"{installed} (latest)", _BOX_OK_STYLE))
            continue
        try:
            # PEP 440-aware comparison, not a string one: a dev/pre-release version (e.g.
            # "4.0.1.dev0") can be numerically AHEAD of the latest published release (e.g.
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
_BOX_VALUE_STYLE = ""
_BOX_OK_STYLE = "#33cc66 bold"
_BOX_WARN_STYLE = "#ffcc00 bold"
# A dev/pre-release install running numerically AHEAD of the latest published release (e.g.
# "4.0.1.dev0" vs. a published "4.0.0") isn't "outdated" (WARN) or indistinguishable from
# exactly-latest (OK) - it's its own third state worth signaling at a glance. Same muted
# saturation as the rest of the palette, not neon.
_BOX_DEV_STYLE = "#cc66cc bold"


def _box_widths(sections: list) -> tuple:
    """(label_width, content_width) computed across every row of `sections`. Factored out of
    _print_box so several separately-printed boxes (one per section - see print_luggage_info)
    can still share one column alignment, exactly as if they were one combined box."""
    all_rows = [row for _, rows in sections for row in rows]
    label_width = max((len(row[0]) for row in all_rows), default=0)
    value_width = max((len(row[1]) for row in all_rows), default=0)
    content_width = max([len(title) for title, _ in sections] + [label_width + 3 + value_width])
    return label_width, content_width


def _print_box(sections: list, widths: tuple = None) -> None:
    """Print sections (a list of (title, rows) tuples) as a single sober, styled box - real
    Unicode box-drawing characters (rounded corners) and the project's orange accent via
    prompt_toolkit, rather than a plain ASCII +/- box. Each row is (label, value) or
    (label, value, value_style) to override _BOX_VALUE_STYLE for just that row (e.g. OK/WARN
    coloring). Multiple sections share one box, each with its own centered title, separated
    from each other by one blank line inside the box; labels are right-aligned so every
    row's ":" lines up; there is no line separating a section's title from its rows.

    :param widths: optional (label_width, content_width) pair, typically from _box_widths()
      computed over a larger set of sections than just these - lets this box's columns line
      up with another box printed separately. Computed from just `sections` if omitted.
    """
    label_width, content_width = widths if widths is not None else _box_widths(sections)
    value_width = content_width - label_width - 3
    # Center titles on the ":" column (label_width + 1 within content), not on the whole
    # line - the ":" is what visually anchors every row, so that's where a title centered
    # "on the table" should sit too. Clamped so a long title (or one near an edge) never
    # pads negative or overflows content_width.
    colon_index = label_width + 1

    def _title_line(title):
        left_pad = colon_index - len(title) // 2
        left_pad = max(0, min(left_pad, content_width - len(title)))
        return " " * left_pad + title + " " * (content_width - len(title) - left_pad)

    fragments = [(_BOX_ACCENT_STYLE, "╭" + "─" * (content_width + 2) + "╮\n")]
    for section_index, (title, rows) in enumerate(sections):
        if section_index > 0:
            fragments.append((_BOX_ACCENT_STYLE, "│ " + " " * content_width + " │\n"))
        fragments.append((_BOX_ACCENT_STYLE, "│ "))
        fragments.append((_BOX_ACCENT_STYLE, _title_line(title)))
        fragments.append((_BOX_ACCENT_STYLE, " │\n"))
        for row in rows:
            label, value = row[0], row[1]
            value_style = row[2] if len(row) > 2 else _BOX_VALUE_STYLE
            fragments.append((_BOX_ACCENT_STYLE, "│ "))
            fragments.append((_BOX_LABEL_STYLE, label.rjust(label_width)))
            fragments.append((_BOX_ACCENT_STYLE, " : "))
            fragments.append((value_style, value.ljust(value_width)))
            fragments.append((_BOX_ACCENT_STYLE, " │\n"))
    fragments.append((_BOX_ACCENT_STYLE, "╰" + "─" * (content_width + 2) + "╯"))

    # file=sys.stdout is explicit on purpose: print_formatted_text's default output target
    # is a singleton cached the first time anything in the process calls it, bound to
    # whatever sys.stdout was AT THAT TIME - later reassigning sys.stdout (e.g. redirecting
    # it) would otherwise silently stop being respected. Passing file= makes this box always
    # write to the current sys.stdout, which is the behavior a CLI tool should have anyway.
    print_formatted_text(prompt_toolkit.formatted_text.FormattedText(fragments), file=sys.stdout)


# Which cryptoluggage release first introduced each on-disk format_version, so `cl info` can
# show a range alongside the bare number. Keep this updated whenever a new format_version
# ships - values are bare version strings ("4.0.0"), the ">=" and "luggage" wording live in
# _format_version_label() itself, not baked into these constants.
_FORMAT_VERSION_SINCE_VERSION = {
    1: "0.0.1",
    2: "4.0.1",
}


def _format_version_label(format_version: int) -> str:
    """Return e.g. '2 (cryptoluggage >= v4.0.0)' for display, falling back gracefully for an
    unknown (future) format_version this running version doesn't know the introduction
    version of."""
    since_version = _FORMAT_VERSION_SINCE_VERSION.get(format_version)
    if since_version is None:
        return str(format_version)
    return f"{format_version} (cryptoluggage >= v{since_version})"


def print_luggage_info(info: dict = None, as_json: bool = False,
                       check_updates: bool = False) -> None:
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

    rows = [("Name", info["name"]),
            ("Size", f"{info['file_size_bytes']} bytes "
                     f"({_format_size_human(info['file_size_bytes'])})"),
            ("SHA-256", info["sha256"])]
    if "error" in info:
        rows.append(("Error", info["error"]))
    else:
        rows.append(("Files", str(info["file_row_count"])))
        if "params_error" in info:
            rows.append(("Parameters", f"could not be read - {info['params_error']}"))
        else:
            # OK (green) if this is the best format/KDF this cryptoluggage version supports,
            # WARN (amber) otherwise - a nudge towards `cl upgrade-format`/`cl passwd
            # --kdf argon2id`, not a claim that the current choice is unsafe.
            best_format_version = max(LuggageParams.supported_format_versions)
            format_style = (_BOX_OK_STYLE if info["format_version"] == best_format_version
                            else _BOX_WARN_STYLE)
            rows.append(("Format version", _format_version_label(info["format_version"]),
                        format_style))
            kdf_style = _BOX_OK_STYLE if info["kdf"] == "argon2id" else _BOX_WARN_STYLE
            rows.append(("KDF", info["kdf"], kdf_style))
            if info["kdf"] == "argon2id":
                rows.append(("  Argon2id memory cost", f"{info['argon2_memory_cost_kib']} KiB"))
                rows.append(("  Argon2id time cost", str(info["argon2_time_cost"])))
                rows.append(("  Argon2id parallelism", str(info["argon2_parallelism"])))
            if info["format_version"] >= 2:
                rows.append(("Luggage ID",
                             info.get("luggage_id") or "(none - predates item 16)"))
            # Rollback check is shown for every format_version, not just >= 2, so its absence
            # for v1 (which has no manifest/generation counter to check against - see
            # ROADMAP.md's rollback-detector item) reads as an explicit "not applicable", not
            # as a row that silently vanished. Presence (does this machine have any local
            # rollback-detector record at all) needs no passphrase - see Luggage.inspect()/
            # rollback_record_present. --check folds the actual comparison (which does need
            # the passphrase - v2 only, the CLI's --check handling below silently no-ops for
            # v1) into the SAME row rather than a second one: WARN (amber) only for an
            # ACTUALLY detected rollback (with the two generation numbers), OK (green) for a
            # verified, un-rolled-back record, and colorless for "no local record to compare"
            # - a missing record is an ordinary, human-explainable situation (new machine,
            # cleared local state), not something to warn about.
            if info["format_version"] < 2:
                rows.append(("Rollback check", "N/A (format v1)"))
            else:
                rollback_check = info.get("rollback_check")
                if rollback_check is not None:
                    if rollback_check["rollback_detected"]:
                        value = (f"POSSIBLE ROLLBACK (current generation "
                                f"{rollback_check['current_generation']}, previously saw "
                                f"generation {rollback_check['recorded_generation']})")
                        rows.append(("Rollback check", value, _BOX_WARN_STYLE))
                    elif rollback_check["recorded_generation"] is not None:
                        value = f"no rollback detected (generation {rollback_check['current_generation']})"
                        rows.append(("Rollback check", value, _BOX_OK_STYLE))
                    else:
                        rows.append(("Rollback check", "no local record"))
                else:
                    present = bool(info.get("rollback_record_present"))
                    rows.append(("Rollback check", "present" if present else "not present"))

    # Lead with identity/trust at a glance (owner's request) - Name, then Format version and
    # Rollback check if present (they won't be if the file couldn't even be read, or its
    # params didn't parse) - everything else (Size, SHA-256, Files/Error/Parameters, KDF and
    # its Argon2id sub-rows, Luggage ID) follows in its existing relative order.
    _lead_labels = ("Name", "Format version", "Rollback check")
    rows = ([row for label in _lead_labels for row in rows if row[0] == label]
           + [row for row in rows if row[0] not in _lead_labels])

    system_section = ("System info", _system_info_rows(check_updates=check_updates))
    luggage_section = ("Luggage info", rows)
    widths = _box_widths([system_section, luggage_section])
    _print_box([system_section], widths=widths)
    print(flush=True)
    _print_box([luggage_section], widths=widths)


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
    best_format_version = max(LuggageParams.supported_format_versions)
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
        (_BOX_ACCENT_STYLE, "passwd"),
        (_BOX_LABEL_STYLE, " or "),
        (_BOX_ACCENT_STYLE, "upgrade-format"),
    ]), file=sys.stdout)
    print()


class CommandNotFoundError(Exception):
    pass


class SecretNotFoundError(Exception):
    def __init__(self, secret_name):
        super().__init__(f"Secret '{secret_name}' not found.")
        self.secret_name = secret_name


class InvalidParametersError(Exception):
    pass


class AutoFire:
    """Automatic CLI helper based on Google's fire.
    """
    name_to_fun = collections.OrderedDict({})

    @classmethod
    def exported_function(cls, aliases=[]):
        def import_function_wrapper(fun):
            names = list(aliases)
            if not names:
                names.append(fun.__name__)
            for name in aliases:
                if name in cls.name_to_fun:
                    raise SyntaxError(f"{name} already defined (set to {cls.name_to_fun[name].__name__}")
                cls.name_to_fun[name] = fun
            return fun

        return import_function_wrapper

    def print_help(self, fun_name=None, show_version=True):
        """Print help.
        """
        if show_version:
            print_formatted_text(prompt_toolkit.formatted_text.FormattedText([
                ("", "You are using "),
                ("bold", f"CryptoLuggage v{cryptoluggage.__version__}"),
                ("", "."),
                ("", " These are the available commands:\n" if fun_name is None else "\n"),
            ]))

        fun_to_names = collections.defaultdict(list)
        for name, fun in self.name_to_fun.items():
            fun_to_names[fun].append(name)
        for name, fun in self.name_to_fun.items():
            names = fun_to_names[fun]
            if name != names[0]:
                continue
            if fun_name is not None and not any(fun_name == n for n in names):
                continue
            shown_args = list(inspect.getfullargspec(fun)[0])
            defaults = inspect.getfullargspec(fun)[3]

            if shown_args[0] == "self":
                shown_args = shown_args[1:]
            for i, arg in enumerate(shown_args):
                try:
                    shown_args[i] = f"{shown_args[i]}"
                    if defaults and i >= len(shown_args) - len(defaults):
                        shown_args[i] += f"={defaults[i - (len(shown_args) - len(defaults))]!r}"
                except IndexError:
                    pass

            doc = inspect.getdoc(fun) or ""
            if doc:
                shown_doc = " ".join(line.strip() for line in doc.splitlines() if line.strip())
            else:
                shown_doc = ""

            format_text_tuples = []
            for name in names:
                format_text_tuples.append(("bold", f"{name} "))
                format_text_tuples.append(("bold", " ".join(f"<{arg}>" for arg in shown_args)))
                format_text_tuples.append(("", "\n"))
            format_text_tuples = format_text_tuples[:-1]  # Remove last \n
            print_formatted_text(prompt_toolkit.formatted_text.FormattedText(format_text_tuples))
            if shown_doc:
                print(textwrap.fill(shown_doc, width=shutil.get_terminal_size().columns))
            print()
            if fun_name is not None:
                break
        else:
            if fun_name is not None:
                raise KeyError(fun_name)

    name_to_fun["help"] = print_help

    def fire(self, command, *args):
        try:
            fun = self.name_to_fun[command]
            fun(self, *args)
        except KeyError:
            raise CommandNotFoundError(command)
        except TypeError:
            raise InvalidParametersError(command)


class Main(AutoFire):
    def __init__(self, luggage):
        self.luggage = luggage

    @AutoFire.exported_function(["scat", "sprint"])
    def print_secret(self, secret_key, *args):
        """Show the contents of a secret.
        """
        if args:
            # Accept spaces in secret names
            secret_key = " ".join((secret_key,) + args)

        secret_name = self.parse_secret_name_or_index(param=secret_key)
        if secret_key != secret_name:
            print(f"Showing secret '{secret_name}':")
        print(self.luggage.secrets[secret_name])

    @AutoFire.exported_function(["qr"])
    def print_secret_qr(self, secret_key, prefix="pass:", *args):
        """Show the contents of a secret and display a QR for all '<prefix> <pass>' lines.
        By default, prefix is 'pass:'. Spaces between the prefix and the pass, and all spaces after the pass
        are automatically ignored."""
        if args:
            print("Error: Too many parameters for qr command. Note that the `qr` command does not accept spaces "
                  "in secret names. Use quotes (\") or apostrophes (') if your secret name contains spaces.")
            return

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

    @AutoFire.exported_function(["sset"])
    def write_secret(self, secret_key, *args):
        """Edit secret with name secret_key. If the name doesn't exist, a new one can be created.
        """
        if args:
            # Accept spaces in secret names
            secret_key = " ".join((secret_key,) + args)

        try:
            secret_name = self.parse_secret_name_or_index(param=secret_key)
        except SecretNotFoundError as ex:
            secret_name = secret_key
        try:
            self.luggage.secrets[secret_name] = prompt_toolkit.prompt(
                f"Editing secret '{secret_name}'. ESC,Enter to save. Ctrl+C to cancel.\n\n",
                multiline=True,
                default=self.luggage.secrets[secret_name] if secret_name in self.luggage.secrets else "")
        except KeyboardInterrupt:
            print(f"Aborting editing of secret '{secret_name}'")
            pass

    @AutoFire.exported_function(["sls", "slist"])
    def list_secrets(self, filter=None):
        """List all secrets. If filter is provided, only secrets that contain that string in the name are shown."""
        if not self.luggage.secrets:
            print("No secrets stored.")
            return
        if not filter:
            for i, secret_name in enumerate(self.luggage.secrets):
                print(f"[{i}] {secret_name}")
        else:
            filter = filter.lower()
            matches_found = False
            for i, secret_name in enumerate(self.luggage.secrets):
                if filter in secret_name.lower():
                    print(f"[{i}] {secret_name}")
                    matches_found = True
            if not matches_found:
                print(f"No secrets found matching filter {filter!r}.")

    @AutoFire.exported_function(["isecrets", "is"])
    def import_secret_csv(self, csv_path):
        """Import a CSV of secrets into the luggage.
        The CSV must have at least two columns. The first column must contain keys
        and the second column must contain their values.
        """
        with open(os.path.expanduser(csv_path), "r") as secrets_file:
            raw_rows = list(csv.reader(secrets_file))

        rows = []
        for row_number, row in enumerate(raw_rows, start=1):
            if len(row) < 2:
                print(f"Warning: skipping malformed row {row_number} in {csv_path!r} "
                      f"(expected at least 2 columns, got {len(row)}).")
                continue
            rows.append((row[0], row[1]))

        secret_dict = dict(rows)
        existing_secret_count = sum(1 for n in secret_dict.keys() if n in self.luggage.secrets)
        if existing_secret_count:
            if str(existing_secret_count) != prompt_toolkit.prompt(
                    f"About to overwrite {existing_secret_count} elements. Type {existing_secret_count} to confirm: "):
                print("Typed text did not match. (Nothing was inserted nor overwriten)")
                return
        for name, value in rows:
            self.luggage.secrets[name] = value

    @AutoFire.exported_function(["esecrets", "es"])
    def export_secret_csv(self, csv_path, force=False):
        """Export all secrets into a unencrypted CSV file.
        The CSV will have two columns. The first column will contain keys and the second column
        will contain their values.
        :param force: if not truthy (the default), refuse to overwrite an existing file at
          csv_path. Pass true/--force to allow overwriting.
        """
        csv_path = os.path.expanduser(csv_path)
        if not parse_bool_flag(force) and os.path.exists(csv_path):
            print(f"{csv_path!r} already exists. Pass 'true' as the second argument (force) "
                  f"to overwrite. Nothing was exported.")
            return
        fd = os.open(csv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", newline="") as secrets_file:
            writer = csv.writer(secrets_file)
            for name, value in sorted(self.luggage.secrets.items()):
                writer.writerow([name, value])

    @AutoFire.exported_function(["srm", "rmsecret"])
    def delete_secret(self, secret_key, *args):
        """Delete a secret from the luggage given its name or its index."""
        if args:
            # Accept spaces in secret names
            secret_key = " ".join((secret_key,) + args)

        del self.luggage.secrets[self.parse_secret_name_or_index(secret_key)]

    @AutoFire.exported_function(["tree"])
    def print_tree(self, filter=None):
        """Print a tree representation of the stored files. If filter is not None, only nodes containing that string in their paths are shown.
        """
        self.luggage.encrypted_fs.print_tree(filter_string=filter)

    @AutoFire.exported_function(["ls", "fls"])
    def print_file_list(self, filter=None):
        """Print a list representation of the stored files.
        If filter is not None, only nodes containing that string in their paths
        are shown.
        """
        self.luggage.encrypted_fs.print_node_list(filter_string=filter)

    @AutoFire.exported_function(["ecp"])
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
        except OverwriteRefuseError as ex:
            print(f"{ex} Pass 'true' as the third argument (force) to overwrite.")

    @AutoFire.exported_function(["icp"])
    def insert_file_or_dir(self, disk_path, virtual_path):
        """Insert a disk's file or directory into the luggage's filesystem at virtual_path.
        """
        disk_path = os.path.expanduser(disk_path)
        try:
            self.luggage.encrypted_fs[virtual_path] = os.path.expanduser(disk_path)
        except OverwriteRefuseError as ex:
            print(f"Path {ex.path!r} already exists in the luggage, refusing to overwrite. "
                  f"You can use `rm {ex.path}` to delete the existing file.")
        except BadPathException as ex:
            print(f"Error inserting {disk_path!r} into the luggage: {ex}.")

    @AutoFire.exported_function(["mv", "fmv"])
    def move(self, source_path, target_path):
        """Move source_path into target_path in the luggage's filesystem.
        """
        try:
            self.luggage.encrypted_fs.move(source_path=source_path, target_path=target_path)
        except KeyError as ex:
            print(f"Error moving file: {ex} not found in the luggage.")
        except BadPathException as ex:
            print(f"Error moving file: {ex}.")
        except OverwriteRefuseError as ex:
            print(f"Error moving file: destination already exists and overwriting is refused. "
                  f"You can delete the destination first with `rm {ex.path}`.")

    @AutoFire.exported_function(["frm", "rm"])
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

    @AutoFire.exported_function(["passwd"])
    def change_password(self) -> bool:
        """Change the luggage's passphrase. Also resets the kdf/argon2 settings to this
        cryptoluggage version's current strongest (Argon2id by default) regardless of what
        this Luggage used before - a routine passphrase change is also an opportunity to
        bring an old/weaker kdf up to today's best. If this Luggage is not yet at the latest
        format_version this cryptoluggage version supports, passwd now ALSO upgrades it there
        as part of the same action (a structural, one-way change - requires typing an
        explicit confirmation sentence first, separate from the passphrase itself). Only via
        this CLI command: the Python API's change_passphrase()/upgrade_format() stay two
        separate calls, each with their own existing constraints unchanged.

        :return: True if the passphrase (and, if applicable, the format) was actually
          changed; False if the command was aborted for any reason (declined confirmation,
          mismatched passphrases) - used by the top-level `cl repass` command to report an
          accurate exit code; ignored by the interactive shell.
        """
        best_format_version = max(LuggageParams.supported_format_versions)
        needs_format_upgrade = self.luggage.params.format_version < best_format_version
        if needs_format_upgrade:
            confirm_text = (f"I UNDERSTAND THIS ALSO UPGRADES FORMAT_VERSION "
                            f"{self.luggage.params.format_version} TO {best_format_version}")
            typed = prompt_toolkit.prompt(
                f"This Luggage is at format_version {self.luggage.params.format_version}; "
                f"changing its passphrase will also upgrade it to format_version "
                f"{_format_version_label(best_format_version)} - a structural, one-way "
                "change (see 'Security model' in the README: AES-256-GCM, an authenticated "
                "manifest, JSON instead of pickle for secrets/files - there is no downgrade "
                "path back). A full backup is taken first regardless. Type exactly the "
                f"following to proceed:\n{confirm_text}\n> ")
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
                self.luggage.upgrade_format(new_passphrase)
                print(f"Passphrase changed and format upgraded to format_version "
                      f"{self.luggage.params.format_version} successfully.")
            else:
                print("Passphrase changed successfully.")
            return True
        finally:
            zero_bytearray(new_passphrase)
            zero_bytearray(confirm_passphrase)

    @AutoFire.exported_function(["upgrade-format", "upgrade_format"])
    def upgrade_format(self, kdf: str = None) -> bool:
        """Upgrade this Luggage's on-disk format in place (currently: format_version 1 -> 2),
        keeping the same passphrase. Takes a backup first. Also resets kdf/argon2 settings to
        this cryptoluggage version's current strongest (Argon2id by default) regardless of
        what this Luggage used before - same reasoning as passwd. kdf="pbkdf2" is deprecated
        and refused (use the Python API's allow_pbkdf2=True if you specifically need it).

        :return: True if the format is at (or was just brought to) the latest supported
          format_version - includes the idempotent "already there, nothing to do" case, same
          convention as e.g. `git pull` already being up to date. False only if the command
          was actually aborted (wrong passphrase, invalid kdf) - used by the top-level
          `cl upgrade` command to report an accurate exit code; ignored by the interactive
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
            return True
        finally:
            zero_bytearray(passphrase)

    @AutoFire.exported_function(["info"])
    def print_info(self):
        """Show information about this open Luggage (and the running environment) - the same
        System info/Luggage info boxes `cl info <path>` prints, plus the Rollback check's
        actual comparison result (format_version >= 2 only) automatically, without an extra
        passphrase prompt (`cl info --check` needs one; this session already is one)."""
        info = cryptoluggage.Luggage.inspect(self.luggage.path)
        if info.get("format_version", 0) >= 2:
            info["rollback_check"] = self.luggage.check_rollback_detector()
        print_luggage_info(info)

    @AutoFire.exported_function(["check"])
    def check_luggage(self):
        """Decrypt and validate every entry in this Luggage, without modifying anything."""
        try:
            result = self.luggage.check()
        except (cryptoluggage.BadPasswordOrCorruptedException,
                cryptoluggage.LuggageIntegrityError) as ex:
            print(f"Check FAILED: {ex}")
            return
        manifest_note = (
            "manifest verified." if result["manifest_verified"] else
            "format_version 1 has no manifest, so a deleted row cannot be detected this way.")
        print(f"Check OK: format_version {result['format_version']}, "
              f"{result['checked_rows']} entries decrypted successfully; {manifest_note}")

    @AutoFire.exported_function(["backup"])
    def backup_luggage(self, dest_path, force=False):
        """Write a consistent copy of this Luggage to dest_path.
        :param force: if not truthy (the default), refuse to overwrite an existing file at
          dest_path. Pass true/--force to allow overwriting.
        """
        dest_path = os.path.expanduser(dest_path)
        try:
            self.luggage.backup(dest_path, overwrite=parse_bool_flag(force))
        except OverwriteRefuseError:
            print(f"{dest_path!r} already exists. Pass 'true' as the second argument (force) "
                  f"to overwrite. Nothing was backed up.")
            return
        print(f"Backed up to {dest_path}.")

    @AutoFire.exported_function(["sign"])
    def sign_data(self, message: str, prev_signature_path: str = None):
        """Authenticate message using this Luggage's master secret (stateless, chainable -
        see README). Prints the resulting record as JSON; save it yourself if you want to
        keep it (e.g. `sign "hello" > record.json`).
        :param prev_signature_path: path to a JSON record file (previously produced by this
          command) to chain onto. Omit to start a new chain.
        """
        prev_signature = None
        if prev_signature_path:
            with open(os.path.expanduser(prev_signature_path), "r") as f:
                prev_signature = json.load(f)
        record = self.luggage.sign(message, prev_signature=prev_signature)
        print(json.dumps(record, indent=2))

    @AutoFire.exported_function(["verify-signature", "verify_signature"])
    def verify_signature_data(self, message: str, record_path: str,
                              prev_signature_path: str = None):
        """Verify a JSON record (produced by `sign`) against message.
        :param record_path: path to the record's JSON file.
        :param prev_signature_path: path to the previous record's JSON file, if record was
          chained onto one - required to confirm chain linkage, not just the record's own
          standalone authenticity. Omit if record was the first in its chain.
        """
        with open(os.path.expanduser(record_path), "r") as f:
            record = json.load(f)
        prev_signature = None
        if prev_signature_path:
            with open(os.path.expanduser(prev_signature_path), "r") as f:
                prev_signature = json.load(f)
        if self.luggage.verify_signature(message, record, prev_signature=prev_signature):
            print("Valid signature.")
        else:
            print("INVALID signature.")

    @AutoFire.exported_function(["passgen"])
    def generate_password(self, length: int = 32, alphabet_type: str = "full") -> str:
        """Generate and print a random password of given length and type.
        :param length: number of characters in the generated password.
        :param alphabet_type: Password alphabet, i.e., the characters allowed in it. Can be one of:
        'full' (all printable characters normally accepted by password fields 
            - 80 characters, or about 6.32 bits of entropy),
        'alpha' (only letters and digits - 62 characters, or about 5.95 bits of entropy).
        """
        length = int(length)
        alphabet_type = alphabet_type.strip().lower()
        if alphabet_type == "full":
            alphabet = r"!@#$%^&*()-_=+[]{}" + string.ascii_letters + string.digits
        elif alphabet_type == "alpha":
            alphabet = string.ascii_letters + string.digits
        else:
            raise InvalidParametersError(
                f"Unrecognized password type {type!r}. Supported types are 'full' and 'alpha'.")
        password = ''.join(secrets.choice(alphabet) for _ in range(length))
        print(f"pass: {password}")

    @AutoFire.exported_function(["quit", "exit"])
    def exit_luggage(self):
        """Close the current Luggage and exit."""
        print("Bye")
        sys.exit(0)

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


def _open_luggage_or_exit(luggage_path, legacy=False):
    """Shared by the open/repass/upgrade top-level commands: prompts for the passphrase, opens
    the Luggage, and handles the rollback typed-confirmation flow identically everywhere it
    can come up - factored out so repass/upgrade don't have to duplicate (or drift from)
    open's own handling of it.

    :return: the opened Luggage. Never returns on failure - every failure mode prints a
      message and calls sys.exit(-1) (or raises SystemExit via a declined confirmation)
      instead.
    """
    if legacy:
        print("--legacy is not available directly from this CLI: it loads the Luggage's "
              "stored parameters through a restricted unpickler, which is never fully "
              "safe against a file tampered with by someone without the passphrase. Run "
              "it inside the sandboxed Docker tool instead:\n\n"
              "  docker/legacy-migrate/migrate-legacy.sh "
              f"{luggage_path}\n\n"
              "That performs the same one-time migration (and needs your passphrase "
              "too), isolated in a network-disabled container so a worst-case exploit of "
              "the unpickler cannot reach anything beyond that one file.")
        sys.exit(-1)
    try:
        passphrase = getpass_bytes("Passphrase: ")
    except KeyboardInterrupt:
        print()
        sys.exit(-1)
    try:
        luggage = cryptoluggage.Luggage(
            path=os.path.expanduser(luggage_path),
            passphrase=passphrase,
            legacy=legacy)
    except cryptoluggage.BadPasswordOrCorruptedException:
        print(f"Cannot open {luggage_path}. Is the password OK?")
        sys.exit(-1)
    except cryptoluggage.PossibleRollbackDetected as ex:
        print(str(ex))
        print()
        confirm_text = f"I ACCEPT GENERATION {ex.current_generation}"
        typed = prompt_toolkit.prompt(
            "If you are sure this is intentional (e.g. you restored an old backup on "
            "purpose), type exactly the following to proceed anyway - this becomes the "
            f"new locally-trusted baseline:\n{confirm_text}\n> ")
        if typed != confirm_text:
            print("Typed text did not match. Refusing to open.")
            sys.exit(-1)
        try:
            luggage = cryptoluggage.Luggage(
                path=os.path.expanduser(luggage_path),
                passphrase=passphrase,
                legacy=legacy,
                accept_rollback=True)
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
        zero_bytearray(passphrase)
    return luggage


def __main__():
    invocation_parser = argparse.ArgumentParser()
    invocation_subparsers = invocation_parser.add_subparsers(dest="command")
    open_parser = invocation_subparsers.add_parser("open")
    open_parser.add_argument("luggage_path")
    open_parser.add_argument(
        "--legacy", action="store_true", default=False,
        help="One-time migration for a Luggage created with cryptoluggage < 3.1.0. Not "
             "available directly here (unpickling attacker-influenced bytes is never fully "
             "safe on the host) - see docker/legacy-migrate/ to run it sandboxed instead.")
    create_parser = invocation_subparsers.add_parser("create")
    create_parser.add_argument("luggage_path")
    repass_parser = invocation_subparsers.add_parser(
        "repass", help="Change a Luggage's passphrase without entering the interactive "
                        "shell - one-shot equivalent of `cl open` + `passwd` + `quit`.")
    repass_parser.add_argument("luggage_path")
    upgrade_parser = invocation_subparsers.add_parser(
        "upgrade", help="Upgrade a Luggage's on-disk format in place without entering the "
                         "interactive shell - one-shot equivalent of `cl open` + "
                         "`upgrade-format` + `quit`.")
    upgrade_parser.add_argument("luggage_path")
    info_parser = invocation_subparsers.add_parser("info")
    info_parser.add_argument("luggage_path", nargs="?", default=None)
    info_parser.add_argument(
        "--json", action="store_true", default=False,
        help="Print machine-readable JSON instead of a table - only the Luggage's own "
             "public information, without the currently-running cryptoluggage version the "
             "table view also shows for convenience.")
    info_parser.add_argument(
        "--check", action="store_true", default=False,
        help="format_version >= 2 only: also report whether this machine's local "
             "rollback-detector record confirms this Luggage's current state (and detect an "
             "actual rollback, with generation numbers, if not). Requires the passphrase "
             "(prompted) - cl info never asks for one otherwise, so this is opt-in and, "
             "unlike a regular open, never writes to the local record.")
    info_parser.add_argument(
        "-v", action="store_true", default=False, dest="check_updates",
        help="Query PyPI for the latest released cryptoluggage/cryptography versions and "
             "color those rows OK/WARN accordingly. The only case where cl info touches the "
             "network at all - off by default. Degrades to 'unknown' (not an error) if "
             "offline or PyPI is unreachable.")

    options = invocation_parser.parse_args()
    if options.command is None:
        invocation_parser.print_help()
        print()
        print("Error: Insufficient commands\n")
        sys.exit(-1)
    elif options.command == "open":
        luggage = _open_luggage_or_exit(options.luggage_path, legacy=options.legacy)
    elif options.command == "repass":
        luggage = _open_luggage_or_exit(options.luggage_path)
        success = Main(luggage=luggage).change_password()
        luggage.close()
        sys.exit(0 if success else -1)
    elif options.command == "upgrade":
        luggage = _open_luggage_or_exit(options.luggage_path)
        success = Main(luggage=luggage).upgrade_format()
        luggage.close()
        sys.exit(0 if success else -1)
    elif options.command == "create":
        passphrase = getpass_bytes("Passphrase: ")
        confirmed_passphrase = getpass_bytes("Confirm passphrase: ")
        try:
            if passphrase == confirmed_passphrase:
                warn_if_weak_passphrase(passphrase)
                try:
                    # No explicit format_version/kdf here: Luggage.create_new()'s own
                    # defaults (LuggageParams.current_format_version/default_kdf) already are
                    # the strongest this cryptoluggage version supports - see ROADMAP.md's
                    # backward-compatibility strategy. That guarantee is about a file created
                    # today always staying readable in the future (permanent read/write
                    # support for every format_version ever shipped, gated only by
                    # supported_format_versions), never about create_new's own default
                    # staying pinned to whatever the newest format was when it first shipped.
                    luggage = cryptoluggage.Luggage.create_new(
                        path=os.path.expanduser(options.luggage_path),
                        passphrase=passphrase)
                except FileExistsError as ex:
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
            print_luggage_info(None, as_json=options.json, check_updates=options.check_updates)
            sys.exit(0)
        try:
            info = cryptoluggage.Luggage.inspect(os.path.expanduser(options.luggage_path))
        except FileNotFoundError as ex:
            print(str(ex))
            sys.exit(-1)
        if options.check and "format_version" in info and info["format_version"] >= 2:
            passphrase = getpass_bytes("Passphrase: ")
            try:
                luggage = cryptoluggage.Luggage(
                    path=os.path.expanduser(options.luggage_path),
                    passphrase=passphrase,
                    update_rollback_detector=False)
                try:
                    info["rollback_check"] = luggage.check_rollback_detector()
                finally:
                    luggage.close()
            except cryptoluggage.BadPasswordOrCorruptedException:
                print(f"Cannot check {options.luggage_path}. Is the password OK?")
                sys.exit(-1)
            finally:
                zero_bytearray(passphrase)
        print_luggage_info(info, as_json=options.json, check_updates=options.check_updates)
        sys.exit(1 if ("error" in info or "params_error" in info) else 0)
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
    main.print_info()
    print()
    print_upgrade_recommendation_if_needed(luggage)
    while True:
        try:
            prompt = "Luggage"
            formatted_text = prompt_toolkit.formatted_text.FormattedText([
                ("#ffe37d bold", "◐ "),
                ("#aaaaaa bold", prompt[:index]),
                ("#ff5500 bold", prompt[index]),
                ("#aaaaaa bold", prompt[index + 1:]),
                ("#ffe37d bold", " ◑ "),
            ])
            index += speed
            speed = -speed if not 0 < index < len(prompt) - 1 else speed

            commands = shlex.split(
                session.prompt(formatted_text, auto_suggest=prompt_toolkit.auto_suggest.AutoSuggestFromHistory()))
            if not commands:
                continue
            try:
                main.fire(commands[0], *commands[1:])
            except CommandNotFoundError:
                print(f"Unrecognized command {commands[0]!r}. Type 'help' to see available commands.")
            except SecretNotFoundError as ex:
                print(f"Secret {ex.secret_name!r} not found.")
            except InvalidParametersError:
                print(f"Invalid parameters for command {commands[0]!r}.\nType 'help {commands[0]}' to see usage.")
        except (KeyboardInterrupt, EOFError):
            main.exit_luggage()


if __name__ == '__main__':
    __main__()
