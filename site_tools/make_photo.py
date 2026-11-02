"""Draw docs/assets/sunset.png: the sample picture stored and shown (icat) on the front page.

    python site_tools/make_photo.py

A generated landscape (no photo licence to worry about); re-run only to change the picture.
"""
import math
import random
from pathlib import Path

from PIL import Image, ImageDraw

W, H = 480, 300
OUT = Path(__file__).resolve().parent.parent / "docs" / "assets" / "sunset.png"


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def main():
    random.seed(7)
    im = Image.new("RGB", (W, H))
    d = ImageDraw.Draw(im)
    horizon = int(H * 0.62)
    sky = [(0.0, (24, 20, 70)), (0.45, (150, 60, 110)), (0.8, (250, 130, 70)), (1.0, (255, 200, 110))]
    for y in range(horizon):
        t = y / horizon
        for (t0, c0), (t1, c1) in zip(sky, sky[1:]):
            if t0 <= t <= t1:
                d.line([(0, y), (W, y)], fill=lerp(c0, c1, (t - t0) / (t1 - t0)))
    for _ in range(70):                                   # a few stars in the dark part
        x, y = random.randrange(W), random.randrange(int(horizon * 0.4))
        d.point((x, y), fill=(255, 255, 230))
    sx, sy, r = int(W * 0.62), horizon - 62, 34           # the sun, between the far and the near ridges
    d = ImageDraw.Draw(im)
    for layer, (base, color, amp) in enumerate([(horizon - 40, (70, 40, 90), 38), (horizon - 22, (45, 28, 70), 30),
                                                (horizon - 6, (22, 14, 40), 22)]):
        if layer == 1:
            d.ellipse([sx - r, sy - r, sx + r, sy + r], fill=(255, 236, 170))
        phase = random.random() * 10
        pts = [(0, horizon)]
        for x in range(0, W + 6, 6):
            y = base - amp * (0.5 + 0.5 * math.sin(x / (50 - 8 * layer) + phase)) - 6 * math.sin(x / 11 + phase)
            pts.append((x, y))
        pts.append((W, horizon))
        d.polygon(pts, fill=color)
    for y in range(horizon, H):                           # lake with the sky reflected and ripples
        t = (y - horizon) / (H - horizon)
        d.line([(0, y), (W, y)], fill=lerp((200, 110, 80), (20, 18, 50), t ** 0.7))
    for y in range(horizon + 2, H, 3):
        half = int(r * (1 - (y - horizon) / (H - horizon)) * 1.6)
        jitter = random.randint(-3, 3)
        d.line([(sx - half + jitter, y), (sx + half + jitter, y)], fill=(255, 215, 150))
    OUT.parent.mkdir(exist_ok=True)
    im.save(OUT, optimize=True)


if __name__ == "__main__":
    main()
