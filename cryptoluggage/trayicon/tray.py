#!/usr/bin/python3
"""The tray icon of `cl gui`: a padlock, green while the GUI is closed (locked) and orange while it is open (unlocked).
Clicking it opens a new browser tab on the GUI's address. Its menu (right click) has "Open", "Lock GUI" and "Exit".

Started and fed by `cl gui` itself (cryptoluggage/web.py): it reads one word per line on its standard input, `open` or
`closed`, and quits when that input ends (so it never outlives `cl gui`). It writes one word on its standard
output when a menu entry is chosen: `exit` for "Exit" (`cl gui` then does the stopping) and `lock` for "Lock GUI" (`cl gui` then
ends the session, which a closed browser tab leaves behind). It must run under the system interpreter
(/usr/bin/python3, python3-gi and librsvg: the bindings are not in a virtual environment), which is why it is a script of its own
that imports nothing from cryptoluggage.

It speaks the StatusNotifierItem D-Bus protocol directly (as KDE Plasma, GNOME with the AppIndicator extension and
others do), not through libayatana-appindicator: that library turns a left click into a menu, and here a plain click must
just open the page. The icon is sent as pixels (rendered from the SVG files next to this script), so there is no
icon-name cache to go stale.

    tray.py --url http://localhost:10099/ [--state open|closed]
"""
import argparse
import os
import subprocess
import sys

import gi
gi.require_version("Gio", "2.0")
gi.require_version("GLib", "2.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Gio, GLib, GdkPixbuf

HERE = os.path.dirname(os.path.abspath(__file__))
ICON_FILES = {"open": os.path.join(HERE, "icons", "padlock-open.svg"),
              "closed": os.path.join(HERE, "icons", "padlock-closed.svg")}
# The artwork is smooth vector art, rendered at the usual panel sizes; the tray picks the size closest to what it needs
# and HiDPI screens get the big ones.
ICON_SIZES = (16, 22, 24, 32, 48, 64, 96, 128, 256)
TITLE = "Cryptoluggage"
TOOLTIP = {"open": "Cryptoluggage GUI: open", "closed": "Cryptoluggage GUI: closed"}
PATH = "/StatusNotifierItem"
IFACE = "org.kde.StatusNotifierItem"
WATCHER = "org.kde.StatusNotifierWatcher"
MENU_PATH = "/MenuBar"
MENU_IFACE = "com.canonical.dbusmenu"
MENU_OPEN, MENU_EXIT, MENU_LOCK = 1, 2, 3
MENU_ITEMS = {MENU_OPEN: "Open", MENU_LOCK: "Lock GUI", MENU_EXIT: "Exit"}     # the entries under the root (id 0), in this order

INTROSPECTION = """<node><interface name="org.kde.StatusNotifierItem">
  <property name="Category" type="s" access="read"/>
  <property name="Id" type="s" access="read"/>
  <property name="Title" type="s" access="read"/>
  <property name="Status" type="s" access="read"/>
  <property name="WindowId" type="u" access="read"/>
  <property name="IconName" type="s" access="read"/>
  <property name="IconPixmap" type="a(iiay)" access="read"/>
  <property name="OverlayIconName" type="s" access="read"/>
  <property name="OverlayIconPixmap" type="a(iiay)" access="read"/>
  <property name="AttentionIconName" type="s" access="read"/>
  <property name="AttentionIconPixmap" type="a(iiay)" access="read"/>
  <property name="AttentionMovieName" type="s" access="read"/>
  <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
  <property name="ItemIsMenu" type="b" access="read"/>
  <property name="Menu" type="o" access="read"/>
  <method name="ContextMenu"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
  <method name="Activate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
  <method name="SecondaryActivate"><arg type="i" direction="in"/><arg type="i" direction="in"/></method>
  <method name="Scroll"><arg type="i" direction="in"/><arg type="s" direction="in"/></method>
  <signal name="NewIcon"/><signal name="NewToolTip"/><signal name="NewStatus"><arg type="s"/></signal>
</interface></node>"""


MENU_INTROSPECTION = """<node><interface name="com.canonical.dbusmenu">
  <property name="Version" type="u" access="read"/>
  <property name="TextDirection" type="s" access="read"/>
  <property name="Status" type="s" access="read"/>
  <property name="IconThemePath" type="as" access="read"/>
  <method name="GetLayout"><arg type="i" direction="in"/><arg type="i" direction="in"/><arg type="as" direction="in"/>
    <arg type="u" direction="out"/><arg type="(ia{sv}av)" direction="out"/></method>
  <method name="GetGroupProperties"><arg type="ai" direction="in"/><arg type="as" direction="in"/>
    <arg type="a(ia{sv})" direction="out"/></method>
  <method name="GetProperty"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="out"/></method>
  <method name="Event"><arg type="i" direction="in"/><arg type="s" direction="in"/><arg type="v" direction="in"/>
    <arg type="u" direction="in"/></method>
  <method name="EventGroup"><arg type="a(isvu)" direction="in"/><arg type="ai" direction="out"/></method>
  <method name="AboutToShow"><arg type="i" direction="in"/><arg type="b" direction="out"/></method>
  <method name="AboutToShowGroup"><arg type="ai" direction="in"/><arg type="ai" direction="out"/>
    <arg type="ai" direction="out"/></method>
  <signal name="LayoutUpdated"><arg type="u"/><arg type="i"/></signal>
  <signal name="ItemsPropertiesUpdated"><arg type="a(ia{sv})"/><arg type="a(ias)"/></signal>
</interface></node>"""


def menu_properties(item):
    """The properties of one menu entry, as the a{sv} the dbusmenu protocol carries; the root is id 0."""
    if item == 0:
        return {"children-display": GLib.Variant("s", "submenu")}
    if item not in MENU_ITEMS:
        return {}
    return {"label": GLib.Variant("s", MENU_ITEMS[item]), "enabled": GLib.Variant("b", True),
            "visible": GLib.Variant("b", True)}


def menu_layout(parent):
    """GetLayout's answer: (revision, (id, properties, children)) from `parent` down."""
    children = [GLib.Variant("(ia{sv}av)", (item, menu_properties(item), [])) for item in MENU_ITEMS] if parent == 0 else []
    return GLib.Variant("(u(ia{sv}av))", (1, (parent, menu_properties(parent), children)))


def pixmaps(state):
    """The icon of `state` as StatusNotifierItem pixmaps: (width, height, ARGB32 bytes in network order) per size."""
    result = []
    for size in ICON_SIZES:
        pixbuf = GdkPixbuf.Pixbuf.new_from_file_at_size(ICON_FILES[state], size, size)
        width, height, stride, channels = pixbuf.get_width(), pixbuf.get_height(), pixbuf.get_rowstride(), pixbuf.get_n_channels()
        raw = pixbuf.get_pixels()
        out = bytearray()
        for y in range(height):
            row = y * stride
            for x in range(width):
                r, g, b = raw[row + x * channels: row + x * channels + 3]
                a = raw[row + x * channels + 3] if channels == 4 else 255
                out += bytes((a, r, g, b))
        result.append((width, height, bytes(out)))
    return result


def pixmap_variant(images):
    """`images` (what pixmaps() returns) as the D-Bus value a(iiay). The pixels go in as one block: letting GLib.Variant
    convert them from Python takes them byte by byte, over a second per icon."""
    byte_array = GLib.VariantType.new("ay")
    return GLib.Variant.new_array(GLib.VariantType.new("(iiay)"), [
        GLib.Variant.new_tuple(GLib.Variant.new_int32(width), GLib.Variant.new_int32(height),
                               GLib.Variant.new_from_bytes(byte_array, GLib.Bytes.new(data), True))
        for width, height, data in images])


class Tray:
    def __init__(self, url, state):
        self.url, self.state = url, state
        # Built once: the tray host reads the properties many times at every change.
        self.icons = {name: pixmap_variant(pixmaps(name)) for name in ICON_FILES}
        self.loop = GLib.MainLoop()
        self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        self.name = f"org.kde.StatusNotifierItem-{os.getpid()}-1"
        node = Gio.DBusNodeInfo.new_for_xml(INTROSPECTION)
        self.bus.register_object(PATH, node.interfaces[0], self._method, self._get, None)
        menu = Gio.DBusNodeInfo.new_for_xml(MENU_INTROSPECTION)
        self.bus.register_object(MENU_PATH, menu.interfaces[0], self._menu_method, self._menu_get, None)
        Gio.bus_own_name_on_connection(self.bus, self.name, Gio.BusNameOwnerFlags.NONE, None, None)
        Gio.bus_watch_name_on_connection(self.bus, WATCHER, Gio.BusNameWatcherFlags.NONE, self._watcher_appeared, None)

    def _watcher_appeared(self, connection, name, owner):
        """Whenever a tray appears (also after it restarts), announce this item to it."""
        try:
            connection.call_sync(WATCHER, "/StatusNotifierWatcher", WATCHER, "RegisterStatusNotifierItem",
                                 GLib.Variant("(s)", (self.name,)), None, Gio.DBusCallFlags.NONE, 3000, None)
        except GLib.Error as error:
            print(f"tray: could not register: {error.message}", file=sys.stderr)

    def _get(self, connection, sender, path, interface, prop):
        empty = GLib.Variant("a(iiay)", [])
        return {
            "Category": GLib.Variant("s", "ApplicationStatus"), "Id": GLib.Variant("s", "cryptoluggage"),
            "Title": GLib.Variant("s", TITLE), "Status": GLib.Variant("s", "Active"), "WindowId": GLib.Variant("u", 0),
            "IconName": GLib.Variant("s", ""), "IconPixmap": self.icons[self.state], "OverlayIconName": GLib.Variant("s", ""),
            "OverlayIconPixmap": empty, "AttentionIconName": GLib.Variant("s", ""), "AttentionIconPixmap": empty,
            "AttentionMovieName": GLib.Variant("s", ""),
            "ToolTip": GLib.Variant("(sa(iiay)ss)", ("", [], TITLE, TOOLTIP[self.state])),
            "ItemIsMenu": GLib.Variant("b", False),     # a left click is Activate; the menu is for the right one
            "Menu": GLib.Variant("o", MENU_PATH),
        }.get(prop)

    def _method(self, connection, sender, path, interface, method, parameters, invocation):
        if method in ("Activate", "SecondaryActivate"):
            self.open_page()
        invocation.return_value(None)

    def _menu_get(self, connection, sender, path, interface, prop):
        return {"Version": GLib.Variant("u", 3), "TextDirection": GLib.Variant("s", "ltr"),
                "Status": GLib.Variant("s", "normal"), "IconThemePath": GLib.Variant("as", [])}.get(prop)

    def _menu_method(self, connection, sender, path, interface, method, parameters, invocation):
        args = parameters.unpack()
        clicked, reply = [], None
        if method == "GetLayout":
            reply = menu_layout(args[0])
        elif method == "GetGroupProperties":
            wanted = args[0] or [0, *MENU_ITEMS]
            reply = GLib.Variant("(a(ia{sv}))", ([(item, menu_properties(item)) for item in wanted],))
        elif method == "GetProperty":
            value = menu_properties(args[0]).get(args[1], GLib.Variant("s", ""))
            reply = GLib.Variant("(v)", (value,))
        elif method == "Event":
            clicked = [args[0]] if args[1] == "clicked" else []
        elif method == "EventGroup":
            clicked = [event[0] for event in args[0] if event[1] == "clicked"]
            reply = GLib.Variant("(ai)", ([],))
        elif method == "AboutToShow":
            reply = GLib.Variant("(b)", (False,))
        elif method == "AboutToShowGroup":
            reply = GLib.Variant("(aiai)", ([], []))
        invocation.return_value(reply)
        for item in clicked:
            self.choose(item)

    def choose(self, item):
        if item == MENU_OPEN:
            self.open_page()
        elif item == MENU_LOCK:
            try:
                print("lock", flush=True)               # to `cl gui`, which ends the session
            except OSError as error:
                print(f"tray: cannot ask cl gui to lock: {error}", file=sys.stderr)
        elif item == MENU_EXIT:
            try:
                print("exit", flush=True)               # to `cl gui`, which stops every instance, itself last
            except OSError as error:
                print(f"tray: cannot ask cl gui to exit: {error}", file=sys.stderr)

    def open_page(self):
        try:
            subprocess.Popen(["xdg-open", self.url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as error:
            print(f"tray: cannot open the page: {error}", file=sys.stderr)

    def set_state(self, state):
        if state not in ICON_FILES or state == self.state:
            return
        self.state = state
        for signal in ("NewIcon", "NewToolTip"):
            self.bus.emit_signal(None, PATH, IFACE, signal, None)

    def _stdin_ready(self, fd, condition):
        if condition & GLib.IO_IN:
            line = sys.stdin.readline()
            if line:
                self.set_state(line.strip())
                return True
        self.loop.quit()                      # `cl gui` closed its end (or died): so do we
        return False

    def run(self):
        GLib.io_add_watch(sys.stdin.fileno(), GLib.PRIORITY_DEFAULT, GLib.IO_IN | GLib.IO_HUP | GLib.IO_ERR, self._stdin_ready)
        self.loop.run()


def main():
    parser = argparse.ArgumentParser(description="The tray icon of cl gui")
    parser.add_argument("--url", required=True)
    parser.add_argument("--state", choices=sorted(ICON_FILES), default="closed")
    args = parser.parse_args()
    Tray(args.url, args.state).run()


if __name__ == "__main__":
    main()
