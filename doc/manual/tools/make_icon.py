"""Render the CLI's padlock art (the same constant the logo uses) to the site icon PNGs.

    python doc/manual/tools/make_icon.py        # rewrites doc/manual/content/assets/lock.png (header) and favicon.png

The art is drawn in a monospace font at a large size, cropped to its ink, padded to a square and scaled down.
Re-run it only if the padlock art or the accent colour changes; the PNGs are committed.
"""
from pathlib import Path
import sys

from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))
from cryptoluggage import __main__ as cli  # noqa: E402

ACCENT = (0xff, 0x55, 0x00, 255)
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"


def render(size: int) -> Image.Image:
    font = ImageFont.truetype(FONT, 64)
    lines = list(cli._LOGO_PADLOCK_LOCKED)
    cw = font.getlength("M")
    ch = 64 * 1.15
    big = Image.new("RGBA", (int(cw * max(map(len, lines))) + 20, int(ch * len(lines)) + 20), (0, 0, 0, 0))
    draw = ImageDraw.Draw(big)
    for i, line in enumerate(lines):
        draw.text((10, 10 + i * ch), line, font=font, fill=ACCENT)
    big = big.crop(big.getbbox())
    side = max(big.size)
    square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    square.paste(big, ((side - big.width) // 2, (side - big.height) // 2))
    return square.resize((size, size), Image.LANCZOS)


if __name__ == "__main__":
    out = HERE.parent / "content" / "assets"
    render(128).save(out / "lock.png")
    render(48).save(out / "favicon.png")
