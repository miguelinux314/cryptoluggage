#!/usr/bin/env python3
"""The security model's two infograms, drawn as static SVG (the manual embeds them as pictures).

    python3 doc/manual/tools/diagrams.py            # writes doc/manual/content/assets/diagrams/*.svg

anatomy.svg  - from what you have (passphrase, TPM, security key) through the keyslots to the master key, the index, the
               chunks and what comes out (secrets, documents). Used in security/index.md.
keyslots.svg - the same first half with the algorithm of every step. Used in security/keyslots.md.

Only the cryptography is drawn: no sizes of rows or blocks. Every algorithm is a monogram on the arrow it belongs to.
Every part links to the page of the manual about it: the links are written as `@@path/to/page.md#anchor@@` and
resolved when the page is built (cl_hooks.py, `::diagram NAME::`); the .svg files are the source, not for viewing alone.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "content" / "assets" / "diagrams"

ACC_DIM = "#a2501f"
GRN = "#7ad39a"                    # the unlocking options: the pale green of the console
GRN_DIM = "#4f9a6c"
TEXT_SCALE = 1.25                  # the pictures are shown at about 70 % of their size: text must stay readable
INK, DIM, LINE = "#e6e6e6", "#9a9a9a", "#8a8a8a"
ACC, ACC_FILL = "#ff5500", "#5a2000"
FONT = "font-family=\"Roboto, 'Helvetica Neue', Arial, sans-serif\""
MONO = "font-family=\"'Roboto Mono', 'DejaVu Sans Mono', monospace\""

# monogram -> (what it is). The legend lists exactly the ones a picture uses.
CHUNK_PAGES = {"secrets": "using/secrets.md", "file tree": "using/files.md", "file contents": "using/files.md",
               "decoy": "security/privacy.md"}
# What a monogram says when the pointer rests on it (an SVG <title>): why that algorithm was chosen. Every figure is
# arithmetic on the numbers named in the text (2**256 keys; 2 GiB per guess), not a measurement of anything.
TIPS = {
    "A2": "Argon2id: turns your passphrase into a key.\n"
          "It needs 2 GiB of memory for EVERY guess, so guessing fast means buying memory, not just chips.\n"
          "An attacker who wants a billion guesses per second (about one second per guess) needs a billion\n"
          "2 GiB runs at once: about 2 million terabytes of fast memory.\n"
          "GPUs and special chips gain little, because memory is what they lack.\n"
          "A weak passphrase is still the weak point.",
    "TP": "TPM 2.0 unseal: the chip hands the key out only on this machine\n"
          "(and, if you choose, only in this boot state).\n"
          "A copy of the file on another computer cannot use this keyslot.",
    "HM": "FIDO2 hmac-secret: the security key computes a secret that never leaves it,\n"
          "and only after a touch (and the PIN, if set).\n"
          "Stealing the file gives nothing; stealing the key alone still needs the PIN.",
    "HK": "HKDF-SHA256: derives the signing identity from the master key with a fixed label.\n"
          "The key that signs is never the key that decrypts.\n"
          "SHA-256 keeps about 128 bits of strength even against a quantum computer.",
    "AE": "AES-256-GCM: encrypts and authenticates every row.\n"
          "A key is one of 2^256 (about 10^77) possibilities. A billion computers, each trying a billion\n"
          "billion keys per second, would need about 4 x 10^42 years: some 3 x 10^32 ages of the universe.\n"
          "Even simply counting up to 2^256 needs more energy than a supernova gives (Schneier's estimate).\n"
          "A quantum computer only halves it, to 128 bits: still out of reach.\n"
          "Any change to a row is detected.",
    "ML": "ML-DSA-87 (FIPS 204, the strongest level): the signature of the luggage.\n"
          "Built to resist quantum computers, which will break RSA and elliptic curves (Shor).\n"
          "Signs and verifies; it never decrypts anything.",
}
ALGO_PAGES = {
    "A2": "security/crypto.md#argon2id-and-the-passphrase",
    "TP": "using/tpm.md",
    "HM": "security/keyslots.md#the-fido2-slot",
    "HK": "security/crypto.md#primitives",
    "AE": "security/crypto.md#primitives",
    "ML": "security/post-quantum.md",
}
ALGOS = {
    "A2": "Argon2id",
    "TP": "TPM 2.0 unseal",
    "HM": "FIDO2 hmac-secret",
    "HK": "HKDF-SHA256",
    "AE": "AES-256-GCM",
    "ML": "ML-DSA-87",
}


class Svg:
    def __init__(self, width: int, height: int, name: str):
        self.w, self.h, self.parts, self.used, self.name = width, height, [], [], name
        self.legend = True                              # the monograms used, and the key, at the bottom
        self.view = None                                # (x, y, w, h): crop the picture to this part of the canvas, after the shift
        self.shift = 0                                  # the drawing is moved right by this much (room for more on the left)

    def go(self, href: str, title: str = ""):
        """Everything drawn until `end()` links to `href` (a page of the manual)."""
        t = f"<title>{title.replace(chr(10), '&#10;')}</title>" if title else ""
        self.add(f'<a href="@@{href}@@" class="cl-dlink">{t}')

    def end(self):
        self.add("</a>")

    def add(self, text: str) -> None:
        self.parts.append(text)

    # ---- primitives --------------------------------------------------------------------------------
    def text(self, x, y, s, size=14, fill=INK, anchor="middle", weight=400, mono=False):
        size = round(size * TEXT_SCALE, 1)
        self.add(f'<text x="{x}" y="{y}" {MONO if mono else FONT} font-size="{size}" fill="{fill}" '
                 f'text-anchor="{anchor}" font-weight="{weight}">{s}</text>')

    def box(self, x, y, w, h, stroke=LINE, fill="none", dash=None, r=8, width=1.6):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" '
                 f'stroke-width="{width}"{d}/>')

    def line(self, points, arrow=False, stroke=LINE, width=1.8, dash=None):
        d = "M" + " L".join(f"{x} {y}" for x, y in points)
        m = (f' marker-end="url(#head-grn-{self.name})"' if arrow == "grn" else
             f' marker-end="url(#head-acc-{self.name})"' if arrow == "acc" else f' marker-end="url(#head-{self.name})"' if arrow else "")
        da = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<path d="{d}" fill="none" stroke="{stroke}" stroke-width="{width}" stroke-linejoin="round"{da}{m}/>')

    def badge(self, x, y, code):
        """A monogram centred at x, y (it sits on an arrow, hiding the part of it behind); it links to its explanation."""
        if code not in self.used:
            self.used.append(code)
        self.go(ALGO_PAGES[code], TIPS[code])
        self.add(f'<rect x="{x - 22}" y="{y - 15}" width="44" height="30" rx="15" fill="#0c0c0c" stroke="{ACC}" stroke-width="1.8"/>')
        self.text(x, y + 6, code, size=12.5, fill=ACC, weight=700)
        self.end()

    def number(self, x, y, n):
        self.add(f'<circle cx="{x}" cy="{y}" r="11" fill="{ACC}"/>')
        self.text(x, y + 5, str(n), size=13, fill="#0c0c0c", weight=700)

    # ---- icons (centred at x, y, about 60 px) --------------------------------------------------------
    def human(self, x, y, color=INK):
        self.add(f'<circle cx="{x}" cy="{y - 14}" r="11" fill="none" stroke="{color}" stroke-width="2"/>'
                 f'<path d="M{x - 22} {y + 26} C{x - 22} {y + 4} {x + 22} {y + 4} {x + 22} {y + 26} Z" fill="none" '
                 f'stroke="{color}" stroke-width="2" stroke-linejoin="round"/>')

    def tpm(self, x, y, color=INK):
        self.add(f'<rect x="{x - 20}" y="{y - 20}" width="40" height="40" rx="4" fill="none" stroke="{color}" stroke-width="2"/>')
        for k in (-12, 0, 12):
            self.add(f'<path d="M{x + k} {y - 20} v-7 M{x + k} {y + 20} v7 M{x - 20} {y + k} h-7 M{x + 20} {y + k} h7" '
                     f'stroke="{color}" stroke-width="2"/>')
        self.text(x, y + 4, "TPM", size=11, weight=700, fill=color)
        self.add(f'<circle cx="{x - 14}" cy="{y - 14}" r="2" fill="{color}"/>')

    def fido(self, x, y, color=INK):
        self.add(f'<rect x="{x - 12}" y="{y - 30}" width="24" height="16" rx="2" fill="none" stroke="{color}" stroke-width="2"/>'
                 f'<rect x="{x - 16}" y="{y - 14}" width="32" height="44" rx="8" fill="none" stroke="{color}" stroke-width="2"/>'
                 f'<circle cx="{x}" cy="{y + 10}" r="8" fill="none" stroke="{color}" stroke-width="2"/>')

    def key(self, x, y, size=1.0, color=ACC):
        s = size
        self.add(f'<g transform="translate({x} {y}) scale({s})" fill="none" stroke="{color}" stroke-width="3" stroke-linecap="round" '
                 f'stroke-linejoin="round"><circle cx="-12" cy="0" r="9"/><path d="M-3 0 H18 M11 0 v7 M18 0 v7"/></g>')

    def lock(self, x, y, color=DIM):
        self.add(f'<g transform="translate({x} {y})" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round">'
                 f'<rect x="-9" y="-3" width="18" height="13" rx="2"/><path d="M-5 -3 v-4 a5 5 0 0 1 10 0 v4"/></g>')

    def document(self, x, y):
        self.add(f'<g transform="translate({x} {y})" fill="none" stroke="{INK}" stroke-width="2" stroke-linejoin="round">'
                 f'<path d="M-15 -22 H5 L15 -12 V22 H-15 Z"/><path d="M5 -22 V-12 H15"/><path d="M-8 0 H8 M-8 8 H8 M-8 16 H2" '
                 f'stroke-linecap="round"/></g>')

    def secret_card(self, x, y, w=196):
        self.box(x, y - 26, w, 52, stroke=INK, r=6, width=1.8)
        self.text(x + 12, y - 4, "user: me@example.org", size=11, anchor="start", mono=True)
        self.text(x + 12, y + 15, "pass: correct-horse-1", size=11, anchor="start", mono=True, fill=ACC)

    # ---- output --------------------------------------------------------------------------------------
    def render(self) -> str:
        defs = (f'<defs><marker id="head-{self.name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
                f'<path d="M0 0 L10 5 L0 10 z" fill="{LINE}"/></marker>'
                f'<marker id="head-acc-{self.name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
                f'<path d="M0 0 L10 5 L0 10 z" fill="{ACC}"/></marker>'
                f'<marker id="head-grn-{self.name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
                f'<path d="M0 0 L10 5 L0 10 z" fill="{GRN}"/></marker></defs>')
        body = "\n".join(self.parts)
        if self.shift:
            body = f'<g transform="translate({self.shift} 0)">' + body + "</g>"
        # the legend: the monograms this picture uses, and what the orange is
        y, x, legend = self.h - 14, 20, []
        for code in self.used:
            legend.append(f'<g><title>{TIPS[code].replace(chr(10), '&#10;')}</title><rect x="{x}" y="{y - 14}" width="30" height="20" rx="10" fill="none" stroke="{ACC}" stroke-width="1.5"/>'
                          f'<text x="{x + 15}" y="{y + 1}" {FONT} font-size="13.5" fill="{ACC}" text-anchor="middle" font-weight="700">{code}</text>'
                          f'<text x="{x + 38}" y="{y + 1}" {FONT} font-size="15" fill="{DIM}">{ALGOS[code]}</text></g>')
            x += 38 + int(8.6 * len(ALGOS[code])) + 26
        legend.append(f'<path d="M{x} {y - 4} h18 M{x + 10} {y - 4} v5 M{x + 17} {y - 4} v5" stroke="{ACC}" stroke-width="2.4" fill="none"/>'
                      f'<circle cx="{x - 4}" cy="{y - 4}" r="6" fill="none" stroke="{ACC}" stroke-width="2.4"/>'
                      f'<text x="{x + 28}" y="{y + 1}" {FONT} font-size="15" fill="{DIM}">key material</text>')
        legend.append(hint) if False else None
        bg = ""                                         # transparent: the page puts it on a black, bordered panel
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{' '.join(str(v) for v in (self.view or (0, 0, self.w, self.h)))}">{defs}\n{bg}\n{body}\n'
                + ("\n".join(legend) if self.legend else "") + "\n</svg>\n")


def brace(s, x, y0, y1):
    """A right-hand curly brace from y0 to y1 at x."""
    ym = (y0 + y1) / 2
    s.add(f'<path d="M{x} {y0} C{x + 9} {y0} {x + 9} {y0} {x + 9} {y0 + 10} V{ym - 10} C{x + 9} {ym - 3} {x + 9} {ym} {x + 18} {ym} '
          f'C{x + 9} {ym} {x + 9} {ym + 3} {x + 9} {ym + 10} V{y1 - 10} C{x + 9} {y1} {x + 9} {y1} {x} {y1}" '
          f'fill="none" stroke="#8a8a8a" stroke-width="1.6"/>')


def pill(s, x, y, text, code=None, color=ACC, fill="none"):
    """A rounded outline around the name of an algorithm (with the reason it was chosen as a tooltip)."""
    w = 14 + int(8.6 * len(text))
    if code:
        s.go(ALGO_PAGES[code], TIPS[code])
    s.add(f'<rect x="{x}" y="{y - 14}" width="{w}" height="24" rx="12" fill="{fill}" stroke="{color}" stroke-width="1.8"/>')
    s.text(x + w / 2, y + 3, text, size=11.5, fill=color, weight=700)
    if code:
        s.end()
    return w


def pillc(s, cx, cy, code, color=ACC):
    """The full name of an algorithm in a pill centred at cx, cy: sits on an arrow, hiding the part behind it."""
    w = 14 + int(8.6 * len(ALGOS[code]))
    pill(s, cx - w / 2, cy + 2, ALGOS[code], code, color=color, fill="#0c0c0c")
    return w


def dec(s, cx, cy, what, h=104):
    """A decrypt block drawn upright and narrow: "decrypt <what>" and the algorithm, written upwards."""
    s.go(ALGO_PAGES["AE"], TIPS["AE"])
    s.box(cx - 31, cy - h / 2, 62, h, stroke=ACC, fill="#2a1a10", r=10, width=1.8)
    for dx, text, size, fill in ((-10, "decrypt", 14, INK), (6, what, 14, INK), (22, ALGOS["AE"], 10.5, ACC)):
        s.add(f'<text transform="translate({cx + dx} {cy}) rotate(-90)" {FONT} font-size="{size}" fill="{fill}" '
              f'text-anchor="middle" font-weight="700">{text}</text>')
    s.end()


def padlock(s, cx, y0, size=4.6):
    """The padlock of the logo (the CLI's own ASCII art) in small type, centred on `cx`, its top at `y0`."""
    import ast, html
    # read from the source, so that this generator needs nothing of the package (not even its dependencies) installed
    source = ast.parse((Path(__file__).resolve().parents[3] / "cryptoluggage" / "__main__.py").read_text(encoding="utf-8"))
    art = next(n.value for n in source.body if isinstance(n, ast.Assign) and n.targets[0].id == "_LOGO_PADLOCK_LOCKED"
               if isinstance(n.targets[0], ast.Name))
    rows = [r.rstrip() for r in ast.literal_eval(art)]
    cw, step = size * 0.602, size * 1.16                # one cell: the font's advance, and a row height that leaves no gaps
    x0 = cx - max(len(r) for r in rows) * cw / 2
    for k, row in enumerate(rows):
        s.add(f'<text xml:space="preserve" x="{x0:.1f}" y="{y0 + (k + 1) * step:.1f}" {MONO} font-size="{size}" fill="{ACC}" '
              f'textLength="{len(row) * cw:.1f}" lengthAdjust="spacingAndGlyphs">{html.escape(row)}</text>')


def anatomy() -> str:
    """Three vertical zones. Left: you and your keys; a selector picks the factor and the keyslot, and a decrypt block
    gives the master key; a second decrypt block opens the data. Middle: ONE block, the file, with the keyslots INSIDE it.
    Right: braces with what each part is, how it is protected and what it holds."""
    bx0, bw = 526, 360                                  # the file block
    tx = bx0 + bw + 62                                  # the descriptions on the right
    shift = 160
    W, H = tx + 270 + shift, 895
    xh = -30                                            # the human-readable column: you, the secret, the document
    s = Svg(W, H, "anatomy")
    s.legend = False                                    # the names are on the arrows
    s.shift = shift
    s.view = (92, -30, 1248, 898)                         # cropped to the drawing: no margin of the canvas around it
    ky = (176, 248, 320)                                # the three keyslot cards ...
    ls = ky                                             # ... and, level with each, your ways in: passphrase, security key, TPM
    inner = bx0 + 16
    lock_x = bx0 + 322                                  # the padlocks of every card stand in this column, in orange

    # headings
    s.text(bx0, 34, "/luggage.lug", size=14, anchor="start", weight=700, mono=True)
    s.text(bx0 + 164, 34, "encrypted SQLite 3 file", size=12, fill=DIM, anchor="start")
    s.box(bx0, 46, bw, 818, stroke="#b0b0b0", r=14, width=2)               # the file: neutral, the orange is for what is encrypted

    # ① row -1: the open configuration, in the clear, on top
    s.go("security/format.md", "Public parameters (id -1)\nNot encrypted, on purpose: the format version, the\nkey-derivation settings and the salt. They are needed\nto open the file, so they cannot be inside it.")
    s.box(bx0 + 12, 58, bw - 24, 48, stroke="#8a8a8a", r=8, width=1.6)
    s.text(bx0 + 26, 78, "id -1", size=11.5, anchor="start", mono=True, weight=700)
    s.text(bx0 + 112, 78, "public parameters", size=12.5, anchor="start", weight=700)
    s.text(bx0 + 112, 95, "salt · key-derivation cost · version", size=10, fill=DIM, anchor="start")
    s.end()
    # ② row 0: the keyslots, inside the file
    s.box(bx0 + 12, 118, bw - 24, 240, stroke="#8a8a8a", r=8, width=1.6)
    s.text(bx0 + 26, 138, "id 0", size=11.5, anchor="start", mono=True, weight=700)
    s.text(bx0 + 112, 138, "keyslots: one per way in", size=12.5, anchor="start", weight=700)
    for i, y in enumerate(ky, 1):
        s.go("security/keyslots.md", "Keyslots and the master key")
        s.box(inner + 4, y - 25, bw - 40, 50, stroke=ACC_DIM, fill="#2a1a10", r=8, width=1.4)
        s.lock(lock_x, y - 1, ACC); s.text(inner + 22, y + 5, f"keyslot {i}", size=12.5, anchor="start", weight=700)
        s.key(inner + 168, y - 8, size=0.5); s.text(inner + 190, y - 5, "master key,", size=10, fill=ACC, anchor="start")
        s.text(inner + 190, y + 9, "wrapped", size=10, fill=ACC, anchor="start")
        s.end()
    # ③ row 1: the central index
    s.go("security/format.md", "Central index (id 1)\nEncrypted with the master key. Says which random id holds\nwhich secret or file, and which rows are decoys.")
    s.box(bx0 + 12, 370, bw - 24, 48, stroke=ACC_DIM, fill="#2a1a10", r=8, width=1.6)
    s.lock(lock_x, 393, ACC)
    s.text(bx0 + 26, 390, "id 1", size=11.5, anchor="start", mono=True, weight=700)
    s.text(bx0 + 112, 390, "central index", size=12.5, anchor="start", weight=700)
    s.text(bx0 + 112, 407, "which id holds what · decoy list", size=10, fill=DIM, anchor="start")
    s.end()
    # ④ the chunks: one block inside the file, with rows that all look alike
    s.box(bx0 + 12, 432, bw - 24, 422, stroke="#8a8a8a", r=8, width=1.6)
    s.text(bx0 + 26, 452, "|id| > 1", size=11.5, anchor="start", mono=True, weight=700)
    s.text(bx0 + 112, 452, "data chunks", size=12.5, anchor="start", weight=700)
    s.text(bx0 + 112, 467, "secrets · files · decoys, all alike", size=10, fill=DIM, anchor="start")
    chunk = (("d90f…42", "b1 5c d8 20 e7 49 0f", ""), ("a8d4…63", "0d f7 93 4a 2b e1 ac", ""),
             ("3e77…b0", "e8 24 5b 90 d3 7f 0a", "secret"), ("7c3a…e1", "4a e9 07 c2 91 3d b6", "file"),
             ("f21c…07", "c2 6e 18 b9 4d a0 f3", ""), ("05be…9a", "77 03 ae f4 1b 9d 62", "file"),
             ("c609…1d", "39 a6 f1 0e 8c 52 d7", "file"), ("9b2e…58", "6f d1 3a 88 c4 0e 7b", ""))
    cy = [492 + k * 44 for k in range(len(chunk))]
    for (rid, data, kind), y in zip(chunk, cy):
        s.go("security/format.md", {"file": "Chunk of a file (id " + rid + ")\nEncrypted with the master key and bound to its own id.\nSeveral rows together make one document.",
                                    "secret": "Chunk holding a secret (id " + rid + ")\nEncrypted with the master key and bound to its own id.",
                                    "": "Decoy (id " + rid + ")\nLooks exactly like a real row, but holds nothing:\nnothing in the index refers to it."}[kind])
        s.box(bx0 + 22, y - 18, bw - 44, 36, stroke=ACC_DIM, fill="#2a1a10", dash="3 3", r=7, width=1.4)
        s.lock(lock_x, y - 1, ACC)
        s.text(bx0 + 40, y + 4, "id " + rid, size=11, anchor="start", mono=True, weight=700)
        s.text(bx0 + 136, y + 4, data if kind else "decoy", size=9.5, fill="#7a6a5a", anchor="start", mono=True)
        s.end()
    s.text(bx0 + bw / 2, 840, "⋮", size=16, fill=DIM)

    # braces and descriptions
    groups = ((58, 106, "① Open configuration", "PLAIN, on purpose", None,
               ("Format version, key-derivation", "settings and the salt."), "security/format.md"),
              (118, 358, "② Keyslots", "AES-256-GCM", "AE",
               ("One per way in, each holding the", "master key wrapped by that way.", "Any one slot is enough."),
               "security/keyslots.md"),
              (370, 418, "③ Central index", "AES-256-GCM", "AE",
               ("Which random id holds which", "item, and which are decoys.", "Rewritten whole on every write."),
               "security/format.md"),
              (432, 854, "④ Chunks", "AES-256-GCM", "AE",
               ("Secrets, file tree, file contents", "and decoys. Ids are random and", "change when an item is written.",
                "Each row is bound to its own id,", "so rows cannot be swapped.", "Real and decoy rows look alike."),
               "security/privacy.md"))
    for y0, y1, title, algo, code, lines, page in groups:
        brace(s, bx0 + bw + 22, y0, y1)
        ym = (y0 + y1) / 2
        top = ym - 18 - 9 * len(lines)
        s.go(page, title.split(" ", 1)[1]); s.text(tx, top, title, size=14, anchor="start", weight=700); s.end()
        pill(s, tx, top + 24, algo, code, color=ACC if code else "#9a9a9a")
        for n, line in enumerate(lines):
            s.text(tx, top + 58 + 18 * n, line, size=12, fill=DIM, anchor="start")

    # LEFT. What you have, and how it unlocks a keyslot. The unlocking options (you, the three factors and what each does
    # to the passphrase, the key or the chip) are green and inside one dashed box
    sx = 312                                            # contacts of your keys
    # the program: one tall block, as tall as the file, between your keys, the file and the RAM; everything that decrypts is inside
    # it, what goes in and out of it (your keys, the rows of the file, the secret and the document) crosses its border; the
    # small padlock of the logo and the name stand above it, outside the box
    bl, br = sx + 34, sx + 192
    assert br + 22 == bx0
    s.go("using/index.md", "cryptoluggage\nThe program: it derives the keys, decrypts in memory only\nand writes the file. Your keys, the file and the RAM are outside it.")
    padlock(s, (bl + br) / 2, -22, size=4.0)
    s.text((bl + br) / 2, 94, "cryptoluggage", size=13, weight=700, mono=True)
    s.box(bl, 112, br - bl, 752, stroke=INK, fill="#131313", r=14, width=2)
    s.end()
    s.add('<g><title>Unlocking options: any one of them opens the luggage.\nThe luggage holds one keyslot for each way you set up.</title>')
    s.box(-64, ls[0] - 64, sx + 8 + 64, ls[2] + 66 - (ls[0] - 64), stroke=GRN_DIM, dash="7 5", r=12, width=1.6)
    s.text(-64 + (sx + 72) / 2, ls[0] - 72, "unlocking options", size=13, fill=GRN, weight=700)
    s.add('</g>')
    s.go("using/tpm.md", "TPM"); s.tpm(60, ls[2], GRN); s.text(60, ls[2] + 46, "this machine", size=12, fill=DIM); s.end()
    # you: the one human, with the two things you give (passphrase, key touch and PIN); the TPM needs nothing from you
    s.go("using/passphrase.md", "Passphrase")
    s.human(xh, ls[1], GRN); s.text(xh, ls[1] - 46, "you", size=12, fill=DIM)
    s.end()
    s.line([(xh + 24, ls[1]), (30, ls[1])], arrow="grn", stroke=GRN_DIM)                   # into the security key
    s.line([(8, ls[0]), (8, ls[1])], stroke=GRN_DIM)
    s.line([(8, ls[0]), (138, ls[0])], arrow="grn", stroke=GRN_DIM)                       # into the Argon2id pill
    s.text(54, ls[0] - 14, "passphrase", size=12, fill=DIM)
    s.go("using/fido2.md", "Hardware key (FIDO2)"); s.fido(60, ls[1], GRN); s.text(60, ls[1] - 38, "security key", size=12, fill=DIM); s.end()
    # selectors: only one input at a time reaches the decrypt hub (the lever touches one contact), same on the keyslot side
    px, hx, hw = sx + 46, sx + 70, 62                  # the lever pivot, the hub
    rp, rc = hx + hw + 24, hx + hw + 46                 # lever pivot and contacts on the keyslot side
    assert rc + 36 == bx0
    for y in ls:
        s.line([(100, y), (sx - 4, y)], stroke=GRN, width=2.2)
        s.add(f'<circle cx="{sx}" cy="{y}" r="4.5" fill="#0c0c0c" stroke="{GRN}" stroke-width="2"/>')
    for y in ky:
        s.line([(bx0 + 20, y), (rc + 4, y)], stroke=ACC, width=2.2)
        s.add(f'<circle cx="{rc}" cy="{y}" r="4.5" fill="#0c0c0c" stroke="{ACC}" stroke-width="2"/>')
    pillc(s, 180, ls[0], "A2", GRN); pillc(s, 190, ls[2], "TP", GRN)
    s.box(112, ls[1] - 38, 193, 76, stroke=GRN_DIM, fill="#0c0c0c", r=10, width=1.4)      # FIDO2 and HKDF in one block
    pillc(s, 208, ls[1] - 18, "HM", GRN); pillc(s, 208, ls[1] + 18, "HK", GRN)
    s.line([(208, ls[1] - 5), (208, ls[1] + 4)], arrow="grn", stroke=GRN)                # FIDO2's secret goes through HKDF
    for pivot, contact, top in ((px, sx + 4, ls[0]), (rp, rc - 4, ky[0])):
        s.line([(pivot, ls[1]), (contact, top + 3)], stroke=ACC, width=3)
        s.add(f'<circle cx="{pivot}" cy="{ls[1]}" r="4.5" fill="{ACC}"/>')
    s.line([(px, ls[1]), (hx - 1, ls[1])], arrow="acc", stroke=ACC)
    s.line([(rp, ls[1]), (hx + hw + 1, ls[1])], arrow="acc", stroke=ACC)
    cx = hx + hw / 2
    dec(s, cx, ls[1], "key", h=96)

    # the hub gives the master key: it sits in the decrypt blocks' column, above the one that opens the index (no lower than
    # the keyslots), and the index row is read through that block like every other row
    ix = cx
    idx_y, my = 448, 345
    s.line([(cx, ls[1] + 49), (cx, my - 27)], arrow="acc", stroke=ACC)
    s.go("security/keyslots.md", "Keyslots and the master key\n256 random bits, in memory only.")
    s.add(f'<circle cx="{ix}" cy="{my}" r="26" fill="{ACC_FILL}" stroke="{ACC}" stroke-width="2"/>')
    s.key(ix, my, size=0.85)
    s.text(ix + 34, my - 1, "master", size=11, fill=ACC, weight=700, anchor="start")
    s.text(ix + 34, my + 13, "key", size=11, fill=ACC, weight=700, anchor="start")
    s.end()
    s.line([(ix, my + 27), (ix, idx_y - 54)], arrow="acc", stroke=ACC)
    bend = bx0 - 30
    s.line([(bx0 + 12, 394), (bend, 394), (bend, idx_y), (ix + 32, idx_y)], arrow="acc", stroke=ACC)   # the index row goes in ...
    dec(s, ix, idx_y, "index")
    gap_y = cy[0] + 22                                  # between the first two chunk rows
    s.line([(ix, idx_y + 53), (ix, gap_y), (bx0 + 12, gap_y)], arrow=True)                  # ... and out come the ids to read
    s.text(br - 8, gap_y + 16, "rows to read", size=9, fill=DIM, anchor="end")
    # the master key also opens the secret and the document, through two more decrypt blocks in the same column; what they
    # output lands in RAM, in a dashed box
    doc_rows = [y for (rid, data, kind), y in zip(chunk, cy) if kind == "file"]
    sec_y = [y for (rid, data, kind), y in zip(chunk, cy) if kind == "secret"][0]
    doc_y = doc_rows[len(doc_rows) // 2]                # the document block sits among its rows
    bus = bx0 - 30
    for y in doc_rows:                                  # several rows make the document
        s.line([(bx0 + 22, y), (bus, y)])
    s.line([(bus, doc_rows[0]), (bus, doc_rows[-1])])
    s.line([(bus, doc_y), (ix + 32, doc_y)], arrow=True)
    s.line([(bx0 + 22, sec_y), (ix + 32, sec_y)], arrow=True)
    dec(s, ix, sec_y, "contents"); dec(s, ix, doc_y, "contents")
    # the master key reaches the two blocks along one dotted line, entering each at the top of its left side
    trunk, kin = ix - 56, 34
    s.line([(ix - 27, my), (trunk, my), (trunk, doc_y - kin)], stroke=ACC, dash="2 6", width=2.2)
    for y in (sec_y, doc_y):
        s.line([(trunk, y - kin), (ix - 32, y - kin)], stroke=ACC, dash="2 6", width=2.2, arrow="acc")
    # what comes out is human-readable, only in RAM (a dashed box: it is never written to disk), the secret and the document in
    # one column, and goes back to you
    colx = 128                                          # the centre of that column
    cardx = colx - 98
    ram_top, ram_bot = sec_y - 66, doc_y + 62
    s.add(f'<g><title>Decrypted in memory only: nothing here is written to disk\nunless you extract it yourself.</title>')
    s.box(-64, ram_top, sx + 8 + 64, ram_bot - ram_top, stroke="#8a8a8a", dash="7 5", r=12, width=1.6)
    s.text(-64 + (sx + 72) / 2, ram_top - 10, '<tspan font-size="17.5" font-weight="700" fill="%s">RAM</tspan>  never written to disk' % INK,
           size=10.5, fill=DIM)
    s.add('</g>')
    s.line([(ix - 32, sec_y), (cardx + 196 + 2, sec_y)], arrow=True)
    s.line([(ix - 32, doc_y), (colx + 20, doc_y)], arrow=True)
    s.go("using/secrets.md", "Secrets"); s.secret_card(cardx, sec_y); s.text(colx, sec_y + 44, "secret", size=12, fill=DIM); s.end()
    s.go("using/files.md", "Files"); s.document(colx, doc_y); s.text(colx, doc_y + 42, "document", size=12, fill=DIM); s.end()
    s.line([(colx - 20, doc_y), (xh, doc_y), (xh, ls[1] + 32)], arrow=True)
    s.line([(cardx, sec_y), (xh, sec_y)])
    return s.render()


def keyslots() -> str:
    W, H = 1120, 520
    s = Svg(W, H, "keyslots")
    rows = (70, 170, 270)
    for y, n, draw, page in zip(rows, ("passphrase", "this machine", "security key"), (s.human, s.tpm, s.fido),
                                ("using/passphrase.md", "using/tpm.md", "using/fido2.md")):
        s.go(page, n); draw(60, y); s.text(60, y + 52, n, size=13, fill=DIM); s.end()
    # a key-encryption key from each factor: the algorithm is on the arrow
    kx = 268
    s.line([(100, rows[0]), (kx - 20, rows[0])], arrow=True); s.badge(176, rows[0], "A2")
    s.text(176, rows[0] - 22, "2 GiB, 4 lanes + salt", size=11.5, fill=DIM)
    s.line([(100, rows[1]), (kx - 20, rows[1])], arrow=True); s.badge(176, rows[1], "TP")
    s.text(176, rows[1] - 22, "chip and boot state", size=11.5, fill=DIM)
    s.line([(100, rows[2]), (kx - 20, rows[2])], arrow=True); s.badge(138, rows[2], "HM"); s.badge(200, rows[2], "HK")
    s.text(168, rows[2] - 22, "touch (and PIN)", size=11.5, fill=DIM)
    for y in rows:
        s.key(kx, y, size=0.85)
    s.text(kx - 10, rows[0] - 50, "key-encryption key", size=12.5, fill=ACC, weight=700, anchor="start")
    # the keyslot it unwraps
    sx, sw = 340, 160
    for i, y in enumerate(rows, 1):
        s.line([(kx + 22, y), (sx - 2, y)], arrow="acc", stroke=ACC)
        s.go("using/keyslots.md", "Keyslots")
        s.box(sx, y - 30, sw, 60, stroke=INK, r=8)
        s.lock(sx + 22, y - 6); s.text(sx + 38, y - 1, f"keyslot {i}", size=13, anchor="start")
        s.text(sx + sw / 2, y + 19, "wrapped master key", size=10.5, fill=DIM)
        s.end()
    bus = sx + sw + 40
    for y in rows:
        s.line([(sx + sw, y), (bus, y)], stroke=ACC)
    s.line([(bus, rows[0]), (bus, rows[2])], stroke=ACC)
    mx, my = bus + 120, rows[1]
    s.line([(bus, my), (mx - 33, my)], arrow="acc", stroke=ACC); s.badge(bus + 42, my, "AE")
    s.text(bus + 6, rows[0] - 22, "any ONE of them", size=12.5, fill=ACC, anchor="start", weight=700)
    s.add(f'<circle cx="{mx}" cy="{my}" r="32" fill="{ACC_FILL}" stroke="{ACC}" stroke-width="2"/>')
    s.key(mx, my, size=1.0)
    s.text(mx, my + 54, "master key", size=13, fill=ACC, weight=700)
    # it decrypts the content
    ox = mx + 150
    s.line([(mx + 33, my), (ox - 2, my)], arrow="acc", stroke=ACC); s.badge((mx + 33 + ox) / 2, my, "AE")
    s.go("security/format.md", "The encrypted content\nThe index, the secrets and the documents, all encrypted\nwith the master key (AES-256-GCM).")
    s.box(ox, my - 50, 160, 100, stroke=INK, r=8)
    for dy, label in ((-22, "index"), (2, "secrets"), (26, "documents")):
        s.text(ox + 80, my + dy + 4, label, size=13)
    s.end()
    # ...and, through HKDF, a signing identity that never decrypts
    iy = 385
    s.line([(mx, my + 74), (mx, iy), (ox - 2, iy)], arrow="acc", stroke=ACC); s.badge(mx + 74, iy, "HK")
    s.box(ox, iy - 24, 160, 48, stroke=INK, r=8)
    s.text(ox + 80, iy - 2, "identity key", size=13); s.text(ox + 80, iy + 15, "signs, never decrypts", size=11.5, fill=DIM)
    s.badge(ox + 195, iy, "ML")
    s.line([(ox + 160, iy), (ox + 176 - 0, iy)], stroke=LINE)
    return s.render()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, make in (("anatomy", anatomy), ("keyslots", keyslots)):
        (OUT / f"{name}.svg").write_text(make(), encoding="utf-8")
        print("wrote", OUT / f"{name}.svg")


if __name__ == "__main__":
    main()
