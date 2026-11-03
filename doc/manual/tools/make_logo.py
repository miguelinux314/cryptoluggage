"""Builds the docs image content/assets/cryptoluggage.png from source/cryptoluggage_logo.jpeg.

    python doc/manual/tools/make_logo.py

The JPEG has a black background (including the dark space inside the shackle). Black becomes transparent: the
background regions are found as large connected near-black areas, and their edge is feathered so the glass keeps a
soft rim. The result is cropped to the padlock and scaled down.
"""
from pathlib import Path

import numpy as np
from PIL import Image
from scipy import ndimage

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "source" / "cryptoluggage_logo.jpeg"
OUT = HERE.parent / "content" / "assets" / "cryptoluggage.png"
DARK = 14            # max(r, g, b) at or below this counts as background
MIN_REGION = 5000    # pixels; smaller dark areas (chip details) stay opaque
SIZE = 400           # output height in pixels


def main():
    rgb = np.asarray(Image.open(SRC).convert("RGB")).astype(np.float32)
    level = rgb.max(axis=2)
    labels, n = ndimage.label(level <= DARK)
    sizes = ndimage.sum(np.ones_like(level), labels, index=range(1, n + 1))
    bg = np.isin(labels, [i + 1 for i, s in enumerate(sizes) if s >= MIN_REGION])
    # Feather: pixels just outside the background fade in over a few pixels
    dist = ndimage.distance_transform_edt(~bg)
    alpha = np.where(bg, 0.0, np.clip(dist / 4.0, 0.0, 1.0))
    img = Image.fromarray(np.dstack([rgb, alpha * 255]).astype(np.uint8), "RGBA")
    img = img.crop(img.getchannel("A").point(lambda v: 255 if v > 8 else 0).getbbox())
    img.thumbnail((SIZE * 2, SIZE))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    img.save(OUT, optimize=True)
    print(f"{OUT.relative_to(HERE.parents[2])}: {img.size[0]}x{img.size[1]}")


if __name__ == "__main__":
    main()
