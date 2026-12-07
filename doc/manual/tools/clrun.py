"""Run `cl` commands in a pseudo-terminal, feeding passphrases and typed answers, and capture what the screen shows.

Used by the cl_example hook to turn doc examples into real output. Nothing here is mocked: the commands run
the real CLI in an isolated sandbox. The pty output goes through a terminal emulator (pyte), so cursor
movement, prompt redraws and spinners end up exactly as a user would see them; the final screen is returned
as text with SGR colour codes.
"""
from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import signal
import struct
import termios
import time
from dataclasses import dataclass, field
from pathlib import Path

import pyte

ROWS = 3000                                   # tall "screen": nothing scrolls away
# A prompt that wants a passphrase (never shown on the page)...
SECRET_PROMPT_RE = re.compile(r"(passphrase|password|PIN|Repeat it|code)[^\[\]?]*:\s*$", re.IGNORECASE)
# ...for a new secret rather than the current one
NEW_PROMPT_RE = re.compile(r"\bnew\b|Repeat it", re.IGNORECASE)
# A prompt that wants a typed word or a yes/no: answered from the block's "> ..." lines, in order
EDITOR_KEYS = {"enter": "\r", "tab": "\t", "ctrl+s": "\x13", "ctrl+g": "\x07", "ctrl+c": "\x03"}
# A Ctrl combination typed into a full-screen editor leaves no trace on the final screen: it is written there, as a key
# ("[Ctrl+S]"), where the cursor was when it was pressed (at the end of what had been typed).
_KEY_COLOUR = "78beff"


def key_label(name: str) -> str:
    return f"[Ctrl+{name.split('+', 1)[1].upper()}]"


EDITOR_KEYS_RE = re.compile(r"\{(" + "|".join(re.escape(k) for k in EDITOR_KEYS) + r")\}")
TYPED_PROMPT_RE = re.compile(r"^>\s*$|\[y/N\]:\s*$|\[Y/n\]:\s*$|Type \S+ to confirm:\s*$")


@dataclass
class Result:
    output: str                  # the final screen, trimmed, with SGR colour codes
    returncode: int
    typed: list = field(default_factory=list)


def _sgr(char) -> str:
    codes = []
    if char.bold:
        codes.append("1")
    fg = char.fg
    if fg != "default":
        if re.fullmatch(r"[0-9a-f]{6}", fg):
            codes.append("38;2;%d;%d;%d" % (int(fg[0:2], 16), int(fg[2:4], 16), int(fg[4:6], 16)))
        else:
            base = {"black": 30, "red": 31, "green": 32, "brown": 33, "blue": 34, "magenta": 35,
                    "cyan": 36, "white": 37}.get(fg.replace("bright", ""), None)
            if base is not None:
                codes.append(str(base + (60 if fg.startswith("bright") else 0)))
    return "\x1b[%sm" % ";".join(codes) if codes else "\x1b[0m"


INPUT_STYLE = "\x1b[1;38;2;255;86;0m"          # what the user types: bold, in the accent colour (one step off the CLI's own
                                                # accent: ansi.to_html marks it as typed input, which a click copies)


def _row(screen: pyte.Screen, y: int, typed_cells: frozenset = frozenset()) -> str:
    row = screen.buffer[y]
    parts, current = [], "\x1b[0m"
    for x in range(screen.columns):
        ch = row[x]
        style = INPUT_STYLE if (y, x) in typed_cells else _sgr(ch)
        if style != current:
            parts.append(style)
            current = style
        parts.append(ch.data)
    if current != "\x1b[0m":              # a row never leaks its colour into the next one
        parts.append("\x1b[0m")
    return "".join(parts).rstrip()


IMAGE_MARK = "\x00IMG\x00"


def render(screen: pyte.Screen, insertions: list | None = None, typed: list | None = None,
           secrets: list | None = None, keys: list | None = None) -> str:
    """The screen as text: one line per row, SGR codes where the style changes, trailing blanks dropped.

    insertions: (row, ansi_prefix, text, image) tuples - a command shown as typed at that row without having been
    run (e.g. kitty's icat), followed by its picture as a marker line."""
    for y, x, label in keys or []:                  # a key pressed, shown where the cursor was
        for i, ch in enumerate(label[: screen.columns - x]):
            screen.buffer[y][x + i] = screen.buffer[y][x + i]._replace(data=ch, fg=_KEY_COLOUR, bold=True)
    cells = set()
    for y, x, word in typed or []:                  # highlight typed echo, only where the screen really shows it
        shown = "".join(screen.buffer[y][i].data for i in range(x, min(x + len(word), screen.columns)))
        if word and shown == word:
            cells.update((y, i) for i in range(x, x + len(word)))
    cells = frozenset(cells)
    lines = [_row(screen, y, cells) for y in range(screen.lines)]
    for row, word in secrets or []:                   # a real terminal shows nothing here: say so
        note = "  \x1b[0m\x1b[38;2;150;150;150m(not displayed in a real terminal)\x1b[0m"
        lines[row] = f"{lines[row]} {INPUT_STYLE}{word}\x1b[0m{note}"
    for row, prefix, text, image in sorted(insertions or [], reverse=True):
        extra = [f"{prefix} {INPUT_STYLE}{text}\x1b[0m"]
        if image:
            extra.append(IMAGE_MARK + image)
        lines[row:row] = extra
    while lines and not re.sub(r"\x1b\[[0-9;]*m", "", lines[-1]).strip():
        lines.pop()
    return "\n".join(lines)


def run(argv: list[str], cwd: Path, env: dict, passphrase: str, answers: list[str],
        new_passphrase: str = "second horse staple", columns: int = 80, timeout: float = 60.0,
        script: list[str] | None = None, show_passphrase: bool = False) -> Result:
    """Run argv under a pty. Passphrase prompts get `passphrase` (`new_passphrase` for "new ..." prompts);
    "> " and [y/N] prompts get the next of `answers`."""
    answers = list(answers)
    script = list(script or [])                     # typed, one per idle moment, into a running shell/prompt
    idle = 0.0
    insertions: list = []
    shown_secrets: list = []                        # (row, text): passphrases, to be drawn after their prompt
    typed_at: list = []                             # (row, col, text) of every non-secret thing we typed
    key_marks: list = []                            # (row, col, label) of the Ctrl keys pressed in an editor
    env = dict(env, COLUMNS=str(columns), LINES="50")
    pid, fd = pty.fork()
    if pid == 0:                                    # child
        os.chdir(cwd)
        os.execvpe(argv[0], argv, env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, columns, 0, 0))
    screen = pyte.Screen(columns, ROWS)
    stream = pyte.ByteStream(screen)
    typed, status = [], None
    answered = None                                 # (row, text) of the prompt last answered
    deadline = time.monotonic() + timeout

    def pump(chunk: bytes) -> None:
        stream.feed(chunk)
        if b"\x1b[6n" in chunk:                     # cursor-position request: answer like a real terminal
            os.write(fd, b"\x1b[%d;%dR" % (screen.cursor.y + 1, screen.cursor.x + 1))

    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                break
            pump(chunk)
            idle = 0.0
            # the prompt is the line the cursor is on
            line = "".join(screen.buffer[screen.cursor.y][x].data
                           for x in range(screen.columns)).rstrip()
            if (screen.cursor.y, line) == answered:
                continue
            if SECRET_PROMPT_RE.search(line):
                answered = (screen.cursor.y, line)
                time.sleep(0.05)
                word = new_passphrase if NEW_PROMPT_RE.search(line) else passphrase
                if show_passphrase:
                    shown_secrets.append((screen.cursor.y, word))
                os.write(fd, (word + "\r").encode())
            elif TYPED_PROMPT_RE.search(line) and answers:
                answered = (screen.cursor.y, line)
                time.sleep(0.05)
                word = answers.pop(0)
                typed_at.append((screen.cursor.y, screen.cursor.x, word))
                typed.append(word)
                os.write(fd, (word + "\r").encode())
        else:
            done, st = os.waitpid(pid, os.WNOHANG)
            if done:
                status = st
                break
            idle += 0.2
            cursor_line = "".join(screen.buffer[screen.cursor.y][x].data for x in range(screen.columns))
            shown = cursor_line.rstrip()
            at_prompt = shown.endswith((":", "◑")) and not SECRET_PROMPT_RE.search(shown)
            if script and idle >= 0.8 and script[0].startswith("\x01"):    # keys for an editor: any idle screen
                keys = script.pop(0)[1:]
                first_ctrl = re.search(r"\{ctrl\+[a-z]\}", keys)
                head, tail = (keys[:first_ctrl.start()], keys[first_ctrl.start():]) if first_ctrl else (keys, "")
                typed_at.append((screen.cursor.y, screen.cursor.x, re.sub(r"\{[a-z+]+\}", "", head)))
                typed.append(keys)
                os.write(fd, EDITOR_KEYS_RE.sub(lambda m: EDITOR_KEYS[m.group(1)], head).encode())
                if tail:
                    while select.select([fd], [], [], 0.5)[0]:       # let the editor draw what was typed
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        pump(chunk)
                    key_marks.append((screen.cursor.y, screen.cursor.x, "".join(
                        key_label(name) for name in re.findall(r"\{(ctrl\+[a-z])\}", tail))))
                    os.write(fd, EDITOR_KEYS_RE.sub(lambda m: EDITOR_KEYS[m.group(1)], tail).encode())
                idle = 0.0
                continue
            if script and idle >= 0.8 and at_prompt:
                while script and script[0].startswith("~"):      # shown as typed, never sent
                    text, _, image = script.pop(0)[1:].partition(" | ")
                    prefix = re.sub(r" +((?:\x1b\[[0-9;]*m)*)$", r"\1", _row(screen, screen.cursor.y))
                    insertions.append((screen.cursor.y, prefix, text.strip(), image.strip()))
            if script and idle >= 0.8 and at_prompt:
                word = script.pop(0)
                typed_at.append((screen.cursor.y, screen.cursor.x, word))
                typed.append(word)
                os.write(fd, (word + "\r").encode())
                idle = 0.0
    timed_out = False
    if status is None:
        # EOF on the pty normally means the child is exiting; give it a moment, then stop it
        for _ in range(50):
            done, st = os.waitpid(pid, os.WNOHANG)
            if done:
                status = st
                break
            time.sleep(0.1)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status = os.waitpid(pid, 0)
            timed_out = True
    try:                                            # whatever is left in the pipe
        while select.select([fd], [], [], 0.05)[0]:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            stream.feed(chunk)
    except OSError:
        pass
    os.close(fd)
    code = os.waitstatus_to_exitcode(status)
    if timed_out and code == 0:
        code = -9
    return Result(render(screen, insertions, typed_at, shown_secrets, key_marks), code, typed)
