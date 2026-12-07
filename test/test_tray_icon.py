#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The icon data of the tray helper (cryptoluggage/trayicon/tray.py). It runs under the system interpreter, which has the
GLib bindings; without them these tests are skipped. No D-Bus, no tray: only the values the helper would answer with."""
import os
import subprocess
import unittest

PYTHON = "/usr/bin/python3"
HELPER_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cryptoluggage", "trayicon")

SCRIPT = """
import sys, time
sys.path.insert(0, sys.argv[1])
import tray
raw = {name: tray.pixmaps(name) for name in tray.ICON_FILES}
class Item:
    icons = {name: tray.pixmap_variant(images) for name, images in raw.items()}
for name, images in raw.items():
    assert Item.icons[name].get_type_string() == "a(iiay)"
    assert [(w, h, bytes(d)) for w, h, d in Item.icons[name].unpack()] == images, name
names = [line.split('name="')[1].split('"')[0] for line in tray.INTROSPECTION.splitlines() if "<property " in line]
start = time.monotonic()
for Item.state in raw:
    for prop in names:
        assert tray.Tray._get(Item(), None, None, None, None, prop) is not None, prop
print(time.monotonic() - start)
assert Item.state and tray.Tray._get(Item(), None, None, None, None, "Menu").get_string() == tray.MENU_PATH
revision, (root, root_properties, children) = tray.menu_layout(0).unpack()
assert root == 0 and root_properties == {"children-display": "submenu"}
assert [(item, properties["label"]) for item, properties, _ in children] == [(1, "Open"), (3, "Lock GUI"), (2, "Exit")]
"""


def _has_bindings():
    if not os.path.exists(PYTHON):
        return False
    check = "import gi; gi.require_version('GdkPixbuf', '2.0'); from gi.repository import GdkPixbuf"
    return subprocess.run([PYTHON, "-c", check], capture_output=True).returncode == 0


@unittest.skipUnless(_has_bindings(), "no GLib bindings for /usr/bin/python3")
class TestTrayIconData(unittest.TestCase):
    def test_same_pixels_and_every_property_is_answered_quickly(self):
        # The tray host reads every property at each lock and unlock: building the icon for each read took over a second
        # per property, and the icon changed many seconds late.
        done = subprocess.run([PYTHON, "-B", "-c", SCRIPT, HELPER_DIR], capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertLess(float(done.stdout), 1.0)


if __name__ == "__main__":
    unittest.main()
