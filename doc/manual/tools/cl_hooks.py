"""MkDocs hooks for the cryptoluggage manual.

Two page-markdown rewrites, both driven by the real code, so the docs cannot drift from it:

``::cl-logo::``
    on a line of its own: the locked-padlock logo, taken from the CLI's own constants.

````
```cl-example
@passphrase correct horse        # optional; this is the default
$ cl create demo.lug
$ cl key list demo.lug
! echo "setup nobody needs to see" > in.csv
```
````
    Runs the commands for real in a throw-away sandbox (own HOME and state directories) under a
    pseudo-terminal and embeds the output, colours included, under the command. ``$`` lines are shown
    and run (through bash, so pipes and redirections work), ``!`` lines run silently, ``> WORD`` answers
    the typed confirmation of the ``$`` line above it. Passphrase prompts are answered automatically
    and never shown. All blocks of one page share one sandbox, in page order, so a page can tell a
    story (create, add, list, remove). A command that exits non-zero fails the build, unless the block
    says ``@fails``. ``^~ cmd | PICTURE`` shows a command as typed into the session without running it, then the picture;
    ``% cut START | END => MARKER`` (after a ``$`` line) replaces a long stretch of that command's output by MARKER;
    ``% run CMD`` (after a ``$`` line) runs CMD instead of the shown command, e.g. a container standing in for
    a fresh machine; ``$~ cmd`` shows a command without running it; ``% image PATH`` puts a picture under the last command.
    ``^ text`` types text at the next prompt of a running shell or guided command (one per idle moment).
    ``^| keys`` types raw keys into a full-screen editor (the secret editor) once the screen is idle, with no Enter
    added: ``{enter}``, ``{tab}``, ``{ctrl+s}`` and ``{ctrl+g}`` stand for those keys.
    ``@recorded NAME`` shows the output recorded by ``python doc/manual/tools/record.py NAME`` (for what the
    build machine cannot do, e.g. a real TPM) instead of running anything. ``@fake-tpm-install`` lets `cl tpm install` run to its end with sudo answered, never executed (doc/manual/tools/fakeinstall.py).
    ``@fido2`` runs it against a software security key (doc/manual/tools/fakekey.py; docs only).
    ``@tpm`` (only while
    recording) lets the sandbox use the machine's TPM.
    ``@fresh`` starts again from an empty sandbox. ``@show-passphrase`` draws the passphrases typed at hidden prompts (a real terminal shows nothing there).
    ``@clean-env`` runs the commands without this checkout on PYTHONPATH and without the `cl` shim (for a real install).
    ``@boxes`` keeps the System/Luggage info boxes the CLI prints (the logo is still cut). ``@full`` keeps the logo and the automatic info boxes that are otherwise cut.

``::cl-switch::``
    on a line of its own: the CLI | GUI buttons of a front-page stage (see javascripts/front-modes.js).
``::gui-shot NAME.png::``
    on a line of its own: the GUI picture NAME under its caption, with an arrow of this page pointing at the one button that
    is pushed in it, when there is one (where it is, is in content/assets/gui/gui-marks.json, written with the pictures by
    tools/gui/shots.py).

The copy button of a command block copies the commands only: the typed lines without the ``$`` prompt, one per line,
never the output (the theme copies a ``data-copy`` attribute of an enclosing element instead of the text). A
``cl-example`` knows its commands; any other highlighted block (``console``, ``text``, plain) gives its lines that
start with ``$ `` (and a line they end with a backslash goes on with). The text stays selectable as ever.

Results are cached under ``.cache/cl-example`` by (code digest, page history, block), so editing prose
or unrelated pages does not re-run anything.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import html as _html
import re
import shutil
import socket
import sys
import tempfile
import textwrap
from pathlib import Path

from mkdocs.exceptions import PluginError

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO))

import ansi  # noqa: E402
import clrun  # noqa: E402

log = logging.getLogger("mkdocs.hooks.cl_example")

CACHE = REPO / ".cache" / "cl-example"
FAKE_HOST = "laptop"
DEFAULT_PASSPHRASE = "elephant within boa"
DEFAULT_NEW_PASSPHRASE = "second horse staple"
FENCE_RE = re.compile(
    r"^(?P<indent>[ \t]*)```cl-example[^\n]*\n(?P<body>.*?)^(?P=indent)```[ \t]*$",
    re.MULTILINE | re.DOTALL)
LOGO_RE = re.compile(r"^(?P<indent>[ \t]*)::cl-logo(?P<text>-text)?::[ \t]*$", re.MULTILINE)      # -text: the wordmark alone

_code_digest: str | None = None


def _digest_of_code() -> str:
    """Hash of everything that can change what an example prints."""
    global _code_digest
    if _code_digest is None:
        h = hashlib.sha256()
        for f in sorted(list((REPO / "cryptoluggage").rglob("*.py")) + list(HERE.glob("*.py"))
                        + list((HERE / "recorded").glob("*.json")) + [REPO / "pyproject.toml"]):
            h.update(f.relative_to(REPO).as_posix().encode())
            h.update(f.read_bytes())
        _code_digest = h.hexdigest()
    return _code_digest


# ----------------------------------------------------------------------------- logo

def _logo_html(padlock: bool = True) -> str:
    """The logo as text, from the CLI's own constants, drawn with the manual's bundled monospace font (extra.css), so every
    glyph has the same cell and the rows line up on every screen. --cols is the art's width in characters: the CSS sizes
    the logo from it."""
    from cryptoluggage import __main__ as cli
    word_rows = [row.rstrip() for row in cli._LOGO_LINES]
    rows = [row.rstrip() for row in cli._LOGO_PADLOCK_LOCKED]
    lead = min(len(row) - len(row.lstrip(" ")) for row in rows if row.strip())
    lock_rows = [row[lead:] for row in rows]
    cols = max(len(row) for row in word_rows)
    block = lambda cls, lines: (f'<code class="{cls}">{_protect_blank(ansi.to_html(chr(10).join(lines)))}</code>')
    lock = block("cl-padlock", lock_rows) if padlock else ""
    return (f'<pre class="cl-logo" style="--cols: {cols}" aria-label="cryptoluggage logo">'
            f'{block("cl-wordmark", word_rows)}{lock}</pre>')


def _protect_blank(text: str) -> str:
    """Python-Markdown ends an HTML block at a blank line: make every line non-blank."""
    return "\n".join(line if line.strip() else "&#32;" for line in text.split("\n"))


# ----------------------------------------------------------------------------- CLI / GUI switch and GUI pictures

SWITCH_RE = re.compile(r"^(?P<indent>[ \t]*)::cl-switch::[ \t]*$", re.MULTILINE)
DIAGRAM_RE = re.compile(r"^(?P<indent>[ \t]*)::diagram (?P<name>[a-z0-9-]+)::[ \t]*$", re.MULTILINE)      # an infogram, inline so its parts link
GUI_START_RE = re.compile(r"^(?P<indent>[ \t]*)::gui-start::[ \t]*$", re.MULTILINE)      # only where starting the GUI applies
GUI_START_HTML = (
    '<div class="cl-start" data-copy="cl gui"><pre><code>'
    '<span class="cl-cmd"><span class="cl-ps">$</span> cl gui</span>&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;&#32;'
    'opens the interface in your browser&#10;'
    '<span class="cl-cmd"><span class="cl-ps">$</span> cl tray install</span>&#32;&#32;'
    'keeps it running from login on, with a tray icon'
    '</code></pre></div>')
SHOT_RE = re.compile(r"^(?P<indent>[ \t]*)::gui-shot (?P<name>[A-Za-z0-9_.-]+)::[ \t]*$", re.MULTILINE)
GUI_ASSETS = Path("assets") / "gui"


def _neutralise(text: str) -> str:
    """`text` escaped for HTML that Markdown must leave alone (it still looks inside raw HTML in indented content)."""
    text = _html.escape(text, quote=True)
    for ch in "*_`[]\\":
        text = text.replace(ch, f"&#{ord(ch)};")
    return text


def _switch_html() -> str:
    """The CLI | GUI buttons of a stage: pressing one shows that kind of example in every stage (front-modes.js)."""
    return ('<div class="cl-switch" role="group" aria-label="Show the command line or the graphical interface">'
            '<a href="#" role="button" data-cl-mode="cli">CLI</a><a href="#" role="button" data-cl-mode="gui">GUI</a></div>')


def _gui_marks(docs_dir: Path) -> dict:
    try:
        return json.loads((docs_dir / GUI_ASSETS / "gui-marks.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


ARROW = 56      # length of the arrow, in CSS pixels (its width is half of that)
GUTTER = 52     # free space to the right of every GUI picture, where the arrows stand (extra.css: .cl-shot-frame)


def _arrow_html(press: dict) -> str:
    """An arrow that points at the button pushed in a GUI picture (`press`, in fractions of the picture). It stands to the
    right of the button, in the free gutter beside the picture and the empty margin of the GUI's own frame, so it never
    lies over another part of the GUI, and points left at the button's edge. Only an arrow: no box, no text; the picture's
    caption says what to do."""
    gap = 4
    place = (f"left:calc({(press['x'] + press['w']) * 100:.3f}% + {gap}px);"
             f"top:calc({(press['y'] + press['h'] / 2) * 100:.3f}% - {ARROW // 4}px)")
    path = "M53 14H10M22 4L4 14L22 24"
    return (f'<span class="cl-arrow" style="{place}"><svg viewBox="0 0 {ARROW} {ARROW // 2}" width="{ARROW}" '
            f'height="{ARROW // 2}" fill="none" stroke-linecap="round" stroke-linejoin="round" role="img" '
            f'aria-label="Arrow: the button to press">'
            f'<path d="{path}" stroke="#000" stroke-opacity=".75" stroke-width="9"/>'
            f'<path d="{path}" stroke="#35c0ff" stroke-width="5"/></svg></span>')


def _gui_shot_html(name: str, marks: dict, base: str) -> str:
    """A GUI picture, untouched, under a caption saying what is done in it. Where one button is pushed in that step, an
    arrow of this page (a colour the GUI does not use) points at it."""
    shot = marks.get(name)
    if shot is None:
        raise PluginError(f"::gui-shot {name}::: no such picture in {GUI_ASSETS / 'gui-marks.json'} "
                          "(run doc/manual/tools/gui/shots.py)")
    src = f"{base}{GUI_ASSETS.as_posix()}/{name}"
    title = _neutralise(shot.get("title", ""))
    arrow = _arrow_html(shot["press"]) if shot.get("press") else ""
    return (f'<figure class="cl-shot"><figcaption class="cl-shot-title">{title}</figcaption>'
            f'<a class="cl-shot-link" href="{src}" target="_blank" rel="noopener" title="Open the picture alone">'
            f'<span class="cl-shot-frame"><img src="{src}" alt="The GUI: {title}" width="{shot["width"]}" '
            f'height="{shot["height"]}" style="width:calc({shot["width"]}px * var(--cl-zoom, 1))" loading="lazy">{arrow}</span></a></figure>')


# ----------------------------------------------------------------------------- sandbox

class Sandbox:
    def __init__(self, root: Path | None = None):
        # A SHORT path (it is printed in some messages and replaced by "~" afterwards; a long one would be
        # wrapped by the terminal and no longer match).
        root = root or Path(tempfile.mkdtemp(prefix="clx-"))
        self.root = root
        shutil.rmtree(root, ignore_errors=True)
        (root / "home").mkdir(parents=True)
        (root / "bin").mkdir()
        shim = root / "bin" / "cl"
        # The hostname shows up in System info and in `key list` (HOST): present a neutral one, so the
        # published output neither leaks the build machine nor misaligns the boxes.
        shim.write_text(
            "#!/bin/sh\n"
            f'exec "{sys.executable}" -c "import platform, runpy, socket, sys; '
            f"platform.node = socket.gethostname = lambda *a: '{FAKE_HOST}'; sys.argv[0] = 'cl'; "
            f"sys.path.insert(0, '{HERE}'); __import__('os').environ.get('CL_DOCS_FAKE_FIDO2') and __import__('fakekey').install(); __import__('fakeinstall').install(); "
            "runpy.run_module('cryptoluggage', run_name='__main__', alter_sys=True)\" \"$@\"\n")
        shim.chmod(0o755)
        home = root / "home"
        self.cwd = home
        self.env = dict(
            os.environ,
            CL_REAL_HOME=os.environ["HOME"], HOME=str(home), XDG_CONFIG_HOME=str(root / "config"), XDG_CACHE_HOME=str(root / "cache"),
            XDG_DATA_HOME=str(root / "data"), XDG_STATE_HOME=str(root / "state"),
            XDG_RUNTIME_DIR=str(root / "run"),
            CRYPTOLUGGAGE_CACHE_DIR=str(root / "cache" / "cryptoluggage"),
            CRYPTOLUGGAGE_NO_UPDATE_CHECK="1", CRYPTOLUGGAGE_NO_FIDO2="1",
            # The System info box says "TPM support: available": the examples force the broker backend, which only
            # matters for that line (none of the example Luggages has a TPM keyslot to try).
            CRYPTOLUGGAGE_TPM_BACKEND="daemon",
            TERM="xterm-256color", PROMPT_TOOLKIT_COLOR_DEPTH="DEPTH_24_BIT",
            PYTHONPATH=str(REPO), PATH=f"{root / 'bin'}{os.pathsep}{os.environ['PATH']}",
            PYTHONDONTWRITEBYTECODE="1", CL_DOCS_ASSETS=str(HERE.parent / "content" / "assets"),
        )
        for k in ("XDG_RUNTIME_DIR",):
            Path(self.env[k]).mkdir(parents=True, mode=0o700)
        self.env.pop("CRYPTOLUGGAGE_DEBUG", None)


# ----------------------------------------------------------------------------- block parsing

class Block:
    def __init__(self, text: str):
        self.text = text
        self.passphrase = DEFAULT_PASSPHRASE
        self.new_passphrase = DEFAULT_NEW_PASSPHRASE
        self.fails = False
        self.full = False
        self.fresh = False
        self.tpm = False
        self.fido2 = False
        self.boxes = False
        self.fake_tpm_install = False
        self.clean_env = False
        self.show_passphrase = False
        self.recorded = None
        self.steps: list[dict] = []          # {"cmd", "shown", "answers"}
        raw_lines, pending = [], None
        for raw in textwrap.dedent(text).splitlines():       # a trailing backslash continues a $ command on the next line
            if pending is not None:
                pending += "\n" + raw.rstrip()
                if not raw.rstrip().endswith("\\"):
                    raw_lines.append(pending)
                    pending = None
            elif raw.rstrip().endswith("\\") and raw.lstrip().startswith(("$ ", "$~ ", "! ")):
                pending = raw.rstrip()
            else:
                raw_lines.append(raw)
        for raw in raw_lines:
            line = raw.rstrip()
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if line.startswith("@passphrase "):
                self.passphrase = line.split(None, 1)[1]
            elif line.startswith("@new-passphrase "):
                self.new_passphrase = line.split(None, 1)[1]
            elif line.startswith("@recorded "):
                self.recorded = line.split(None, 1)[1].strip()
            elif line.strip() == "@show-passphrase":
                self.show_passphrase = True
            elif line.strip() == "@clean-env":
                self.clean_env = True
            elif line.strip() == "@fake-tpm-install":
                self.fake_tpm_install = True
            elif line.strip() == "@boxes":
                self.boxes = True
            elif line.strip() == "@fido2":
                self.fido2 = True
            elif line.strip() == "@tpm":
                self.tpm = True
            elif line.startswith("^~ "):                        # typed in the shown session but not run: "cmd | picture"
                if not self.steps:
                    raise PluginError("cl-example: '^~ input' before any command")
                self.steps[-1]["script"].append("~" + line[3:])
            elif line.startswith("^| "):                        # raw keys for a full-screen editor: "text{enter}{ctrl+s}"
                if not self.steps:
                    raise PluginError("cl-example: '^| keys' before any command")
                self.steps[-1]["script"].append("\x01" + line[3:])
            elif line == "^" or line == "^ " or line.startswith("^ "):          # a bare ^ types just Enter
                if not self.steps:
                    raise PluginError("cl-example: '^ input' before any command")
                self.steps[-1]["script"].append(line[2:])
            elif line.strip() == "@fresh":
                self.fresh = True
            elif line.strip() == "@fails":
                self.fails = True
            elif line.strip() == "@full":
                self.full = True
            elif line.startswith("$~ "):                        # shown but not run (needs a kitty terminal, ...)
                self.steps.append({"cmd": line[3:], "shown": True, "answers": [], "script": [], "norun": True})
            elif line.startswith("% cut "):                    # shorten this step's output: A .. (not incl.) B => marker
                if not self.steps:
                    raise PluginError("cl-example: '% cut' before any command")
                m = re.fullmatch(r"% cut (.+?) \| (.+?)(?: => (.+))?", line)
                if not m:
                    raise PluginError(f"cl-example: cannot parse {line!r} (use: % cut START | END => MARKER)")
                self.steps[-1].setdefault("cuts", []).append(m.groups())
            elif line.startswith("% run "):                    # what really runs, when the shown command cannot
                if not self.steps:
                    raise PluginError("cl-example: '% run' before any command")
                self.steps[-1]["run"] = line[len("% run "):].strip()
            elif line.startswith("% image "):                  # a picture shown under the last command's output
                if not self.steps:
                    raise PluginError("cl-example: '% image' before any command")
                self.steps[-1]["image"] = line[len("% image "):].strip()
            elif line.startswith("$ "):
                self.steps.append({"cmd": line[2:], "shown": True, "answers": [], "script": []})
            elif line.startswith("! "):
                self.steps.append({"cmd": line[2:], "shown": False, "answers": [], "script": []})
            elif line.startswith("> "):
                if not self.steps:
                    raise PluginError("cl-example: '> answer' before any command")
                self.steps[-1]["answers"].append(line[2:])
            else:
                raise PluginError(f"cl-example: cannot parse line {line!r} "
                                  "(start with '$ ' to run and show, '! ' to run silently, '> ' to answer)")


# ----------------------------------------------------------------------------- output clean-up

def cut_output(text: str, start: str, end: str, marker: str = "...") -> str:
    """Replace the output from the line matching start up to (not including) the one matching end by marker."""
    start_re, end_re = re.compile(start), re.compile(end)
    kept, skipping = [], False
    for line in text.split("\n"):
        plain = ansi.strip(line)
        if not skipping and start_re.search(plain):
            skipping = True
            kept.append(marker)
        if skipping and end_re.search(plain):
            skipping = False
        if not skipping:
            kept.append(line)
    return "\n".join(kept)


def _clean(raw: str, cmd: str, full: bool, home: str, boxes: bool = False) -> str:
    """Drop what is noise in a manual (the logo, the info boxes `cl` shows around every command) unless asked."""
    from cryptoluggage import __main__ as cli
    lines = raw.split("\n")
    if not full:
        plain = [ansi.strip(l).strip() for l in lines]
        # the logo (wordmark + padlock), wherever it appears
        first = cli._LOGO_LINES[0].strip()
        last_logo = cli._LOGO_PADLOCK_LOCKED[-1].strip()
        i = 0
        while i < len(plain):
            if plain[i] == first:
                end = next((j for j in range(i, min(i + 60, len(plain))) if plain[j] == last_logo), None)
                if end is None:        # the help screens print the wordmark alone
                    end = next((j for j in range(i, min(i + 8, len(plain)))
                                if plain[j] == cli._LOGO_LINES[-1].strip()), None)
                if end is not None:
                    del lines[i:end + 1], plain[i:end + 1]
                    continue
            i += 1
        # the System info / Luggage info boxes, unless the command is about info
        if not boxes and not re.search(r"\binfo\b", cmd):
            keep, i = [], 0
            while i < len(lines):
                if plain[i].startswith("╭"):
                    j = i
                    while j < len(lines) and not plain[j].startswith("╰"):
                        j += 1
                    title = plain[i + 1] if i + 1 < len(lines) else ""
                    if "System info" in title or "Luggage info" in title:
                        i = j + 1
                        continue
                keep.append(lines[i])
                i += 1
            lines = keep
    text = "\n".join(lines)
    text = text.replace(home, "~").replace(socket.gethostname(), FAKE_HOST)
    # tidy: trailing blanks, runs of blank lines, leading blank lines
    text = "\n".join("" if not ansi.strip(l).strip() else l.rstrip() for l in text.split("\n"))
    text = re.sub(r"\n{3,}", "\n\n", text).strip("\n")
    return text


# ----------------------------------------------------------------------------- running a page

def _run_page(page_key: str, blocks: list[Block]) -> list[list[dict]]:
    """Run every block of a page in order in one sandbox; returns per block a list of {cmd, out}."""
    sb = Sandbox()
    results = []
    ids: list[str] = []
    for n, block in enumerate(blocks, 1):
        recorded = json.loads((HERE / "recorded" / f"{block.recorded}.json").read_text()) if block.recorded else []
        if block.recorded and not block.steps:
            results.append(recorded)
            continue
        if block.fresh and n > 1:                    # a story restarts: empty home again
            shutil.rmtree(sb.root, ignore_errors=True)
            sb = Sandbox()
            ids.clear()
        shown = []
        for step in block.steps:
            # <id1>, <id2>... = the keyslot ids of the latest `key list` (they are random per run)
            step["cmd"] = re.sub(r"<id(\d+)>", lambda m: ids[int(m.group(1)) - 1], step["cmd"])
            if step.get("norun"):
                shown.append({"cmd": step["cmd"], "out": "", "image": step.get("image")})
                continue
            env = dict(sb.env)
            if block.clean_env:                          # a user's shell: not this checkout's code, no `cl` shim
                env.pop("PYTHONPATH", None)
                env["PATH"] = os.pathsep.join(p for p in env["PATH"].split(os.pathsep) if p != str(sb.root / "bin"))
            if block.tpm:                                 # recording on a machine with a real TPM
                env.pop("CRYPTOLUGGAGE_NO_TPM", None)
                env.pop("CRYPTOLUGGAGE_TPM_BACKEND", None)
            if block.fake_tpm_install:                   # `cl tpm install` that never runs sudo, see fakeinstall.py
                env["CL_DOCS_FAKE_TPM_INSTALL"] = "1"
            if block.fido2:                              # the documentation-only software key, see fakekey.py
                env.pop("CRYPTOLUGGAGE_NO_FIDO2", None)
                env["CL_DOCS_FAKE_FIDO2"] = str(sb.root / "fakekey.json")
            res = clrun.run(["bash", "-c", step.get("run") or step["cmd"]], sb.cwd, env, block.passphrase, step["answers"],
                            block.new_passphrase, script=step["script"], show_passphrase=block.show_passphrase)
            expected_fail = block.fails and step is block.steps[-1]
            if res.returncode != 0 and not expected_fail:
                raise PluginError(
                    f"cl-example on page {page_key!r}, block {n}: `{step['cmd']}` exited {res.returncode}:\n"
                    f"{ansi.strip(res.output)[-1500:]}")
            sent = [w for w in step["script"] if not w.startswith("~")]
            if len(res.typed) != len(step["answers"]) + len(sent):
                raise PluginError(f"cl-example on page {page_key!r}, block {n}: `{step['cmd']}` was given "
                                  f"{step['answers'] + sent} but only {res.typed} were typed")
            if res.returncode == 0 and expected_fail:
                raise PluginError(f"cl-example on page {page_key!r}, block {n}: `{step['cmd']}` was expected "
                                  "to fail (@fails) but exited 0")
            found = re.findall(r"^│ ([0-9a-f]{6}) {2,}\w", ansi.strip(res.output), re.MULTILINE)
            if found:
                ids[:] = found
            if step["shown"]:
                out = _clean(res.output, step["cmd"], block.full, str(sb.cwd), block.boxes)
                for start, end, marker in step.get("cuts", []):
                    out = cut_output(out, start, end, marker or "...")
                if out.count("\n") > 120:
                    log.warning("cl-example: `%s` prints %d lines; add a '%% cut' to keep the manual readable",
                                step["cmd"].split("\n")[0][:60], out.count("\n") + 1)
                shown.append({"cmd": step["cmd"], "image": step.get("image"), "out": out})
        results.append(recorded + shown)
    shutil.rmtree(sb.root, ignore_errors=True)
    return results


def _copy_attribute(text: str) -> str:
    """` data-copy="..."` for an element: what the copy button of the block inside puts on the clipboard. Newlines are
    written as character references, so that indenting the block (inside tabs) does not change them. Nothing when
    there is no text."""
    if not text.strip():
        return ""
    return ' data-copy="' + _html.escape(text, quote=True).replace("\n", "&#10;") + '"'


def _typed_lines(text: str) -> str:
    """The commands of a shell session as shown: the lines that start with `$ `, without it, and the lines that go on
    after a trailing backslash. Empty when there are none."""
    typed, continuing = [], False
    for line in text.splitlines():
        if line.startswith("$ "):
            line, continuing = line[2:], True
        elif not continuing:
            continue
        typed.append(line)
        continuing = line.rstrip().endswith("\\")
    return "\n".join(typed)


_HIGHLIGHTED_RE = re.compile(r'<div class="([^"]*\bhighlight\b[^"]*)">(.*?)</pre>', re.DOTALL)


def on_page_content(content: str, page, config, files):
    """Give every highlighted block that shows `$ command` lines a data-copy attribute (see the module docstring)."""
    def mark(found):
        text = _html.unescape(re.sub(r"<[^>]+>", "", found.group(2)))
        copy = _copy_attribute(_typed_lines(text))
        return f'<div class="{found.group(1)}"{copy}>{found.group(2)}</pre>' if copy else found.group(0)
    return _HIGHLIGHTED_RE.sub(mark, content)


def _render(shown: list[dict], indent: str, cols: int = 0, base: str = "") -> str:
    parts = []
    for step in shown:
        cmd = ansi.to_html(step["cmd"])
        parts.append(f'<span class="cl-cmd"><span class="cl-ps">$</span> {cmd}</span>')
        if step["out"]:
            buf = []
            for line in step["out"].split("\n"):
                if line.startswith(clrun.IMAGE_MARK):
                    if buf:
                        parts.append(_protect_blank(ansi.to_html("\n".join(buf))))
                        buf = []
                    parts.append(f'<img class="cl-icat" src="{base}{line[len(clrun.IMAGE_MARK):]}" alt="">')
                else:
                    buf.append(line)
            if buf:
                parts.append(_protect_blank(ansi.to_html("\n".join(buf))))
        if step.get("image"):
            parts.append(f'<img class="cl-icat" src="{base}{step["image"]}" alt="">')
    body = "\n".join(parts)
    # inside indented content (tabs) Markdown still sees inline syntax in raw HTML: neutralise it
    for ch in "*_`[]\\":
        body = body.replace(ch, f"&#{ord(ch)};")
    # ...and a line that starts like a Markdown block (a # heading, a - list, a > quote, a table row, "1.") is not one
    body = re.sub(r"(?m)^([ \t]*)([#>+\-|=~:!?]|\d+[.)])", lambda m: m.group(1) + "".join(f"&#{ord(c)};" for c in m.group(2)), body)
    # the terminal is as wide as the widest line of the page's examples (the pty caps that at 80 columns)
    width = f' style="--cols: {cols}; width: calc({cols}ch + 2.2em + 16px)"' if cols else ""
    typed = "\n".join(ansi.strip(step["cmd"]) for step in shown)
    html_block = f'<div class="cl-term"{width}{_copy_attribute(typed)}><pre><code>{body}</code></pre></div>'
    return "\n".join(indent + l for l in html_block.split("\n"))


# ----------------------------------------------------------------------------- hook entry points

def _plan(src_path: str, markdown: str):
    """(page_key, matches, blocks, keys) of a page; keys chain the code digest and every block before it."""
    matches = list(FENCE_RE.finditer(markdown))
    blocks = [Block(m.group("body")) for m in matches]
    page_key = re.sub(r"[^A-Za-z0-9_.-]+", "_", src_path)
    keys, h = [], hashlib.sha256(_digest_of_code().encode())
    for b in blocks:
        h.update(b.text.encode())
        h.update(FAKE_HOST.encode())
        keys.append(h.hexdigest())
    return page_key, matches, blocks, keys


def _cached(page_key: str, keys: list):
    try:
        data = json.loads((CACHE / f"{page_key}.json").read_text())
    except (OSError, ValueError):
        return None
    return data["results"] if data.get("keys") == keys else None


def _run_and_store(page_key: str, blocks: list, keys: list):
    results = _run_page(page_key, blocks)
    CACHE.mkdir(parents=True, exist_ok=True)
    (CACHE / f"{page_key}.json").write_text(json.dumps({"keys": keys, "results": results}))
    return results


def on_pre_build(config):
    """Run every page whose examples are not cached, several pages at once (each in its own sandbox).

    Each cl command derives a 2 GiB Argon2id key, so the number of parallel pages is capped
    (CL_EXAMPLE_JOBS, default 3) to keep memory in check."""
    import multiprocessing
    ctx = multiprocessing.get_context("fork")        # children inherit this module: nothing to pickle
    todo = []
    for f in sorted(Path(config["docs_dir"]).rglob("*.md")):
        rel = f.relative_to(config["docs_dir"]).as_posix()
        page_key, matches, blocks, keys = _plan(rel, f.read_text())
        if matches and _cached(page_key, keys) is None:
            todo.append((rel, page_key, blocks, keys))
    if not todo:
        return
    jobs = max(1, int(os.environ.get("CL_EXAMPLE_JOBS", "3")))
    log.info("cl-example: running %d page(s), %d at a time", len(todo), jobs)
    CACHE.mkdir(parents=True, exist_ok=True)

    def child(page_key, blocks, keys):
        err = CACHE / f"{page_key}.err"
        err.unlink(missing_ok=True)
        try:
            _run_and_store(page_key, blocks, keys)
        except BaseException as ex:                   # reported by the parent, with the page name
            err.write_text(str(ex))
            os._exit(1)
        os._exit(0)

    running: list = []
    errors = []
    while todo or running:
        while todo and len(running) < jobs:
            rel, pk, blocks, keys = todo.pop(0)
            proc = ctx.Process(target=child, args=(pk, blocks, keys))
            proc.start()
            running.append((rel, pk, proc))
        for item in list(running):
            rel, pk, proc = item
            proc.join(timeout=0.2)
            if proc.exitcode is not None:
                running.remove(item)
                if proc.exitcode == 0:
                    log.info("cl-example: %s done", rel)
                else:
                    errors.append(f"{rel}: " + (CACHE / f"{pk}.err").read_text())
    if errors:
        raise PluginError("cl-example failed:\n" + "\n".join(errors))


def _source_version() -> str:
    """The version of the checkout being documented, read from its pyproject.toml (the installed package's metadata can be
    stale: an editable install keeps the version it had when it was installed). "4.0.0" for a release, "4.0.0.dev0" while
    pyproject.toml says "4.0.0-dev"."""
    from packaging.version import Version
    found = re.search(r'(?m)^version\s*=\s*"([^"]+)"', (REPO / "pyproject.toml").read_text(encoding="utf-8"))
    if found:
        return str(Version(found.group(1)))
    import cryptoluggage
    return cryptoluggage.__version__


def on_config(config):
    """The site title carries the version of the cryptoluggage this manual was built from."""
    config["site_name"] = f"cryptoluggage {_source_version()}"
    return config


def _diagram_html(name: str, docs_dir: Path, page_src: str) -> str:
    """The infogram assets/diagrams/NAME.svg inline (links in an <img> do not work); its @@page.md#anchor@@ links become
    the addresses of those pages, seen from this page (directory URLs)."""
    svg = (docs_dir / "assets" / "diagrams" / f"{name}.svg").read_text(encoding="utf-8")
    src = Path(page_src)
    base = "../" * (len(src.parent.parts) + (0 if src.name == "index.md" else 1))

    def address(found):
        target, _, anchor = found.group(1).partition("#")
        path = Path(target)
        url = base + (str(path.parent) + "/" if path.name == "index.md" else str(path.with_suffix("")) + "/")
        return url.replace("./", "", 1) if url.startswith(base + "./") else url + (f"#{anchor}" if anchor else "")
    svg = re.sub(r"@@([^@]+)@@", address, svg)
    svg = re.sub(r"</?title>|<title>[^<]*</title>", lambda m: m.group(0), svg)
    return '<div class="cl-diagram-inline">' + "".join(line.strip() for line in svg.splitlines()) + "</div>"


def _page_base(src_path: str) -> str:
    """The way up from a page to the docs root (directory URLs), for the assets its examples show."""
    src = Path(src_path)
    return "../" * (len(src.parent.parts) + (0 if src.name == "index.md" else 1))


def on_page_markdown(markdown: str, page, config, files):
    markdown = DIAGRAM_RE.sub(lambda m: m.group("indent") + _diagram_html(m.group("name"), Path(config["docs_dir"]), page.file.src_path), markdown)
    markdown = LOGO_RE.sub(lambda m: textwrap.indent(_logo_html(padlock=not m.group("text")), m.group("indent")), markdown)
    markdown = SWITCH_RE.sub(lambda m: m.group("indent") + _switch_html(), markdown)
    markdown = GUI_START_RE.sub(lambda m: m.group("indent") + GUI_START_HTML, markdown)
    if SHOT_RE.search(markdown):
        marks = _gui_marks(Path(config["docs_dir"]))
        src = Path(page.file.src_path)
        base = "../" * (len(src.parent.parts) + (0 if src.name == "index.md" else 1))     # directory URLs
        markdown = SHOT_RE.sub(lambda m: m.group("indent") + _gui_shot_html(m.group("name"), marks, base), markdown)
    page_key, matches, blocks, keys = _plan(page.file.src_path, markdown)
    if not matches:
        return markdown
    results = _cached(page_key, keys) or _run_and_store(page_key, blocks, keys)
    cols = max((len(ansi.strip(line)) for shown in results for step in shown
                for line in [f"$ {step['cmd']}", *step["out"].split("\n")]
                if not line.startswith(clrun.IMAGE_MARK)), default=0)
    out, last = [], 0
    for m, shown in zip(matches, results):
        out.append(markdown[last:m.start()])
        out.append(_render(shown, m.group("indent"), min(cols, 100), _page_base(page.file.src_path)))
        last = m.end()
    out.append(markdown[last:])
    return "".join(out)
