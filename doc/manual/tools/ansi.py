"""Turn the ANSI output of `cl` into small, safe HTML (colour + bold only)."""
from __future__ import annotations

import html
import re

SGR_RE = re.compile(r"\x1b\[([0-9;]*)m")
OTHER_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-ln-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[=>]")
ANY_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[=>]")

_BASIC = ["#000000", "#cd3131", "#0dbc79", "#e5e510", "#2472c8", "#bc3fbc", "#11a8cd", "#e5e5e5"]
_BRIGHT = ["#666666", "#f14c4c", "#23d18b", "#f5f543", "#3b8eea", "#d670d6", "#29b8db", "#ffffff"]


def strip(text: str) -> str:
    """Plain text: every escape sequence removed."""
    return ANY_ESC_RE.sub("", text)


def _color_256(n: int) -> str:
    if n < 8:
        return _BASIC[n]
    if n < 16:
        return _BRIGHT[n - 8]
    if n < 232:
        n -= 16
        levels = [0, 95, 135, 175, 215, 255]
        return "#%02x%02x%02x" % (levels[n // 36], levels[(n // 6) % 6], levels[n % 6])
    g = 8 + (n - 232) * 10
    return "#%02x%02x%02x" % (g, g, g)


def to_html(text: str) -> str:
    """HTML-escaped text with <span style> for the colours/bold the SGR codes ask for."""
    text = OTHER_ESC_RE.sub("", text)
    out: list[str] = []
    fg, bold, open_span = None, False, False
    pos = 0

    def close():
        nonlocal open_span
        if open_span:
            out.append("</span>")
            open_span = False

    def reopen():
        nonlocal open_span
        close()
        style = []
        if fg:
            style.append(f"color:{fg}")
        if bold:
            style.append("font-weight:bold")
        if style:
            typed = ' class="cl-in"' if fg == "#ff5600" and bold else ""      # what the user typed (clrun.INPUT_STYLE)
            out.append(f'<span{typed} style="{";".join(style)}">')
            open_span = True

    for m in SGR_RE.finditer(text):
        out.append(html.escape(text[pos:m.start()], quote=False))
        pos = m.end()
        codes = [int(c) if c else 0 for c in m.group(1).split(";")] or [0]
        i = 0
        while i < len(codes):
            c = codes[i]
            if c == 0:
                fg, bold = None, False
            elif c == 1:
                bold = True
            elif c == 22:
                bold = False
            elif c == 39:
                fg = None
            elif 30 <= c <= 37:
                fg = _BASIC[c - 30]
            elif 90 <= c <= 97:
                fg = _BRIGHT[c - 90]
            elif c == 38 and i + 1 < len(codes):
                if codes[i + 1] == 2 and i + 4 < len(codes):
                    fg = "#%02x%02x%02x" % tuple(codes[i + 2:i + 5])
                    i += 4
                elif codes[i + 1] == 5 and i + 2 < len(codes):
                    fg = _color_256(codes[i + 2])
                    i += 2
            i += 1
        reopen()
    out.append(html.escape(text[pos:], quote=False))
    close()
    return "".join(out)
