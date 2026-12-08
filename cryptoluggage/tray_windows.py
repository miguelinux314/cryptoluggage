# -*- coding: utf-8 -*-
"""The tray icon of `cl gui` on Windows (draft: written without a Windows machine, not yet run on one).

Same look and menu as the Linux one (cryptoluggage/trayicon/tray.py): a padlock, green while the GUI is closed and
orange while it is open; a click, or "Open", opens the page; the menu also has "Lock GUI" and "Exit". Unlike the Linux
helper it runs inside the `cl gui` process, on a thread of its own (pystray's `run_detached`), because a bundled
`cl.exe` has no separate interpreter to start a helper script with. The menu entries call the same two functions that
the Linux helper's `lock` and `exit` words end in (web.TrayLink's on_lock and on_exit).

It needs the optional extra `tray` (`pip install cryptoluggage[tray]`: pystray and Pillow). Without them, `create` raises
TrayNotAvailable and `cl gui` just runs without an icon, as on a Linux desktop with no tray.
"""
import webbrowser

TITLE = "Cryptoluggage"
TOOLTIP = {"open": "Cryptoluggage GUI: open", "closed": "Cryptoluggage GUI: closed"}
# the colours of the SVG padlocks next to trayicon/tray.py
COLOURS = {"closed": (0x33, 0xCC, 0x66, 255), "open": (0xFF, 0x55, 0x00, 255)}


class TrayNotAvailable(Exception):
    """pystray or Pillow is not installed, or the system has no notification area to put the icon in."""


def render_icon(state: str, size: int = 64):
    """The padlock for `state` ("open" or "closed") as a Pillow RGBA image, drawn at 4 times the size and reduced so that
    its edges are smooth. The same drawing as trayicon/icons/padlock-*.svg, in the same 64 x 64 units."""
    from PIL import Image, ImageDraw
    scale = 4
    unit = size * scale / 64
    colour = COLOURS[state]
    image = Image.new("RGBA", (size * scale, size * scale), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    def at(*points):
        return [value * unit for value in points]

    width = round(8 * unit)
    # the shackle: a stroke 8 wide with round ends, as in the SVG. Closed: both legs reach the body. Open: the right
    # leg stops short, and the arc sits 2 units higher.
    centre_y, right_end = (17, 21) if state == "open" else (19, 30)
    outer = 12 + 4                                          # the stroke's outer radius (PIL draws an arc's width inwards)
    draw.arc(at(32 - outer, centre_y - outer, 32 + outer, centre_y + outer), 180, 360, fill=colour, width=width)
    draw.line(at(20, centre_y, 20, 30), fill=colour, width=width)
    draw.line(at(44, centre_y, 44, right_end), fill=colour, width=width)
    for x, y in ((20, 30), (44, right_end)):
        radius = 4 * unit
        draw.ellipse([x * unit - radius, y * unit - radius, x * unit + radius, y * unit + radius], fill=colour)
    # the body, with the keyhole cut out
    draw.rounded_rectangle(at(10, 28, 54, 61), radius=10 * unit, fill=colour)
    clear = (0, 0, 0, 0)
    draw.ellipse(at(32 - 5.5, 41 - 5.5, 32 + 5.5, 41 + 5.5), fill=clear)
    draw.rounded_rectangle(at(29, 42, 35, 53), radius=3 * unit, fill=clear)
    return image.resize((size, size), Image.LANCZOS)


class WindowsTray:
    """The icon in the notification area. `on_lock` and `on_exit` are called (from pystray's thread) for the menu entries
    "Lock GUI" and "Exit"; the page is opened here."""

    def __init__(self, url: str, state: str, on_lock=None, on_exit=None, pystray=None):
        if pystray is None:
            try:
                import pystray
                import PIL.Image  # noqa: F401  (pystray needs it for the icon: fail here, not on the first draw)
            except ImportError as ex:
                raise TrayNotAvailable(
                    "pystray and Pillow are not installed (pip install cryptoluggage[tray])") from ex
        self._pystray = pystray
        self.url, self.state = url, state
        self._on_lock, self._on_exit = on_lock, on_exit
        self._images = {name: render_icon(name) for name in COLOURS}
        menu = pystray.Menu(
            pystray.MenuItem("Open", self._open, default=True),      # the default entry is what a left click does
            pystray.MenuItem("Lock GUI", self._lock),
            pystray.MenuItem("Exit", self._exit))
        self.icon = pystray.Icon("cryptoluggage", self._images[state], TOOLTIP[state], menu)

    def _open(self, icon=None, item=None) -> None:
        webbrowser.open(self.url)

    def _lock(self, icon=None, item=None) -> None:
        if self._on_lock is not None:
            self._on_lock()

    def _exit(self, icon=None, item=None) -> None:
        if self._on_exit is not None:
            self._on_exit()

    def start(self) -> None:
        """Show the icon and return at once (the icon's own thread keeps it alive)."""
        self.icon.run_detached()

    def set_state(self, state: str) -> None:
        if state in self._images and state != self.state:
            self.state = state
            self.icon.icon = self._images[state]
            self.icon.title = TOOLTIP[state]

    def stop(self) -> None:
        try:
            self.icon.stop()
        except Exception:                      # it is going away: nothing to tell
            pass
