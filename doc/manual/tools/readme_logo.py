#!/usr/bin/env python3
"""The README's logo as a picture: python3 doc/manual/tools/readme_logo.py

The ASCII art (doc/manual/content/assets/readme-logo.txt) is 41 columns wide, more than a phone's screen shows in a code block
(GitHub's gives about 36 to 40), so the README would scroll sideways there. A picture scales to the screen instead.
This draws that same text, in the manual's orange on a transparent background, with headless Chromium and writes
doc/manual/content/assets/readme-logo.png (trimmed, at twice the size for sharp edges). Needs chromium and Pillow.
"""
import html
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
OUT = HERE.parent / "content" / "assets" / "readme-logo.png"
ACCENT = "#ff5500"
SCALE = 2
LOCK_SIZE = 14      # the padlock is drawn at 70% of the wordmark size, as on the front page it is smaller too


def main() -> int:
    chromium = os.environ.get("CHROMIUM") or shutil.which("chromium") or shutil.which("chromium-browser") \
        or shutil.which("google-chrome")
    if not chromium:
        print("readme_logo: chromium not found (set $CHROMIUM)", file=sys.stderr)
        return 1
    text = (OUT.parent / "readme-logo.txt").read_text(encoding="utf-8")
    rows = text.rstrip("\n").split("\n")
    blank = rows.index("")                                    # the wordmark, a blank row, then the padlock
    word, lock = rows[:blank], [r for r in rows[blank + 1:]]
    indent = min(len(r) - len(r.lstrip()) for r in lock if r.strip())
    lock = [r[indent:] for r in lock]                         # the padlock block is centred as a whole below
    page = ("<!doctype html><meta charset=utf-8><style>html,body{margin:0;background:transparent}"
            f"body{{padding:20px}}pre{{color:{ACCENT};font:20px/1.1 'DejaVu Sans Mono',monospace;white-space:pre;"
            "width:fit-content;margin:0 auto}}"
            f"pre.lock{{font-size:{LOCK_SIZE}px;margin-top:16px}}</style>"
            f"<pre>{html.escape(chr(10).join(word))}</pre><pre class=lock>{html.escape(chr(10).join(lock))}</pre>")
    with tempfile.TemporaryDirectory() as tmp:
        src, shot = Path(tmp) / "logo.html", Path(tmp) / "logo.png"
        src.write_text(page, encoding="utf-8")
        subprocess.run([chromium, "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                        "--default-background-color=00000000", f"--force-device-scale-factor={SCALE}",
                        "--window-size=700,640", f"--screenshot={shot}", src.as_uri()],
                       check=True, capture_output=True, timeout=60)
        from PIL import Image
        image = Image.open(shot).convert("RGBA")
        box = image.getchannel("A").point(lambda a: 255 if a > 8 else 0).getbbox()
        pad = 6 * SCALE
        box = (max(0, box[0] - pad), max(0, box[1] - pad), box[2] + pad, box[3] + pad)
        OUT.parent.mkdir(parents=True, exist_ok=True)
        image.crop(box).save(OUT, optimize=True)
    print(f"{OUT.relative_to(REPO)}: {OUT.stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
