#!/usr/bin/env python3
"""The README's logo as a picture: python3 doc/manual/tools/logo_images.py

The manual draws the logo as text (::cl-logo:: in cl_hooks.py, styled in content/stylesheets/extra.css, with the bundled
monospace font). GitHub's README cannot load a font of ours and a code block there uses whatever monospace font the reader's
system has (on phones: one without the box and block glyphs, so the rows drift apart), so for the README alone the same art
is drawn here, with the same bundled font (content/assets/fonts/cl-mono.woff), by headless Chromium: the manual's orange,
a transparent background, trimmed, at twice the size for sharp edges:

    content/assets/readme-logo.png     wordmark and padlock (README.md; padlock at 70%)

Needs chromium and Pillow.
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
ASSETS = HERE.parent / "content" / "assets"
ACCENT = "#ff5500"
SCALE = 2
WORD_PX = 20
IMAGES = {"readme-logo.png": 0.70}    # padlock size, None: no padlock
FONT = ASSETS / "fonts" / "cl-mono.woff"


def art() -> tuple[list[str], list[str]]:
    sys.path.insert(0, str(REPO))
    from cryptoluggage import __main__ as cli
    lock = list(cli._LOGO_PADLOCK_LOCKED)
    indent = min(len(r) - len(r.lstrip()) for r in lock if r.strip())
    return list(cli._LOGO_LINES), [r[indent:] for r in lock]


def page(word: list[str], lock: list[str], lock_scale) -> str:
    text = f"<pre>{html.escape(chr(10).join(word))}</pre>"
    if lock_scale:
        text += f"<pre class=lock>{html.escape(chr(10).join(lock))}</pre>"
    return ("<!doctype html><meta charset=utf-8><style>"
            f"@font-face{{font-family:'CL Mono';src:url('{FONT.as_uri()}')}}html,body{{margin:0;background:transparent}}body{{padding:20px}}"
            f"pre{{color:{ACCENT};font:{WORD_PX}px/1.16 'CL Mono',monospace;font-kerning:none;font-variant-ligatures:none;white-space:pre;width:fit-content;margin:0 auto}}"
            f"pre.lock{{font-size:{round(WORD_PX * (lock_scale or 1))}px;margin-top:16px}}</style>{text}")


def main() -> int:
    chromium = os.environ.get("CHROMIUM") or shutil.which("chromium") or shutil.which("chromium-browser") \
        or shutil.which("google-chrome")
    if not chromium:
        print("logo_images: chromium not found (set $CHROMIUM)", file=sys.stderr)
        return 1
    from PIL import Image
    word, lock = art()
    ASSETS.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        for name, lock_scale in IMAGES.items():
            src, shot = Path(tmp) / "logo.html", Path(tmp) / "logo.png"
            src.write_text(page(word, lock, lock_scale), encoding="utf-8")
            subprocess.run([chromium, "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                            "--password-store=basic", "--use-mock-keychain",
                            "--default-background-color=00000000", f"--force-device-scale-factor={SCALE}",
                            "--window-size=700,640", f"--screenshot={shot}", src.as_uri()],
                           check=True, capture_output=True, timeout=60)
            image = Image.open(shot).convert("RGBA")
            box = image.getchannel("A").point(lambda a: 255 if a > 8 else 0).getbbox()
            pad = 6 * SCALE
            image.crop((max(0, box[0] - pad), max(0, box[1] - pad), box[2] + pad, box[3] + pad)).save(ASSETS / name, optimize=True)
            print(f"{(ASSETS / name).relative_to(REPO)}: {(ASSETS / name).stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
