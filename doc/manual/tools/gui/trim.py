#!/usr/bin/env python3
"""Crops the GUI pictures to the GUI's own orange frame (plus one pixel), and moves the arrows' rectangles in
content/assets/gui/gui-marks.json to match. Pictures already trimmed are left alone, so it can run after every shots.py run
(shots.py takes new pictures with a one pixel margin already; this is for pictures taken with a wider one).

    python3 doc/manual/tools/gui/trim.py
"""
import json
from pathlib import Path

from PIL import Image

OUT = Path(__file__).resolve().parents[2] / "content" / "assets" / "gui"


def frame(image):
    """The box (left, top, right, bottom) around the strong orange pixels: the GUI's frame."""
    rgb = image.convert("RGB")
    width, height = rgb.size
    pixels = rgb.load()
    xs, ys = [], []
    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            if r > 200 and g < 130 and b < 60:
                xs.append(x); ys.append(y)
    return min(xs), min(ys), max(xs) + 1, max(ys) + 1


def main():
    marks_file = OUT / "gui-marks.json"
    marks = json.loads(marks_file.read_text(encoding="utf-8"))
    for name, entry in marks.items():
        path = OUT / name
        if not path.exists():
            continue
        image = Image.open(path)
        left, top, right, bottom = frame(image)
        left, top = max(0, left - 1), max(0, top - 1)
        right, bottom = min(image.width, right + 1), min(image.height, bottom + 1)
        if (left, top, right, bottom) == (0, 0, image.width, image.height):
            continue
        old_w, old_h = image.size
        image.crop((left, top, right, bottom)).save(path, optimize=True)
        new_w, new_h = right - left, bottom - top
        press = entry.get("press")
        if press:
            press["x"] = (press["x"] * old_w - left) / new_w
            press["y"] = (press["y"] * old_h - top) / new_h
            press["w"] = press["w"] * old_w / new_w
            press["h"] = press["h"] * old_h / new_h
        entry["width"], entry["height"] = new_w, new_h
        print(f"{name}: {old_w}x{old_h} -> {new_w}x{new_h}")
    marks_file.write_text(json.dumps(marks, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
