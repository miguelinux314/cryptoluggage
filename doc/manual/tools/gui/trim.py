#!/usr/bin/env python3
"""Crops the GUI pictures to the GUI's own orange frame (plus one pixel), makes everything outside that frame transparent (the
corners the frame's rounded border leaves), and moves the arrows' rectangles in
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


def is_frame(pixel):
    r, g, b = pixel[:3]
    return r > 120 and r - b > 60


def clear_outside(image):
    """Makes transparent what lies outside the frame: the pixels reachable from a corner without crossing the orange border."""
    image = image.convert("RGBA")
    width, height = image.size
    pixels = image.load()
    seen = set()
    todo = [(x, y) for x, y in ((0, 0), (width - 1, 0), (0, height - 1), (width - 1, height - 1)) if not is_frame(pixels[x, y])]
    while todo:
        x, y = todo.pop()
        if (x, y) in seen or not (0 <= x < width and 0 <= y < height) or is_frame(pixels[x, y]):
            continue
        seen.add((x, y))
        pixels[x, y] = (0, 0, 0, 0)
        todo.extend(((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)))
    return image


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
        old_w, old_h = image.size
        if (left, top, right, bottom) == (0, 0, old_w, old_h):
            if image.mode == "RGBA" and image.getpixel((0, 0))[3] == 0:
                continue                                # trimmed and cleared already
            clear_outside(image).save(path, optimize=True)
            print(f"{name}: corners cleared")
            continue
        clear_outside(image.crop((left, top, right, bottom))).save(path, optimize=True)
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
