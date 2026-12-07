#!/usr/bin/env python3
"""The manual's monospace font: python3 doc/manual/tools/make_font.py

The terminal pictures and the logo are drawn with box-drawing and block characters. A phone's own monospace font lacks many
of them and every missing one comes from another fallback font with another width, so rows and boxes drift apart. The manual
therefore ships one font for them: a subset of DejaVu Sans Mono (licence: content/assets/fonts/DejaVu-LICENSE.txt) in
content/assets/fonts/, regular and bold with the same glyphs (the same advance width: bold never changes the grid).

The glyph set is the one of the regular file already there (add characters to it by listing them in EXTRA below). Needs
fontTools and the DejaVu Sans Mono files of the system (fonts-dejavu-core).
"""
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont

HERE = Path(__file__).resolve().parent
FONTS = HERE.parent / "content" / "assets" / "fonts"
SYSTEM = Path("/usr/share/fonts/truetype/dejavu")
FILES = {"cl-mono.woff": "DejaVuSansMono.ttf", "cl-mono-bold.woff": "DejaVuSansMono-Bold.ttf"}
EXTRA = ""      # more characters for the subset


def main() -> int:
    codepoints = set(TTFont(FONTS / "cl-mono.woff").getBestCmap()) | {ord(c) for c in EXTRA}
    for out, source in FILES.items():
        if not (SYSTEM / source).exists():
            print(f"make_font: {SYSTEM / source} not found (install fonts-dejavu-core)", file=sys.stderr)
            return 1
    for out, source in FILES.items():
        options = subset.Options()
        options.flavor = "woff"
        options.layout_features = []            # no ligatures, no kerning: one glyph, one cell
        options.hinting = False
        options.notdef_outline = True
        font = subset.load_font(str(SYSTEM / source), options)
        subsetter = subset.Subsetter(options)
        subsetter.populate(unicodes=codepoints)
        subsetter.subset(font)
        subset.save_font(font, str(FONTS / out), options)
        print(f"{out}: {(FONTS / out).stat().st_size // 1024} KB, {len(codepoints)} characters")
    return 0


if __name__ == "__main__":
    sys.exit(main())
