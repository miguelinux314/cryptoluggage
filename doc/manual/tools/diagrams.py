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
        m = (f' marker-end="url(#head-acc-{self.name})"' if arrow == "acc" else f' marker-end="url(#head-{self.name})"' if arrow else "")
        da = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<path d="{d}" fill="none" stroke="{stroke}" stroke-width="{width}" stroke-linejoin="round"{da}{m}/>')

    def badge(self, x, y, code):
        """A monogram centred at x, y (it sits on an arrow, hiding the part of it behind); it links to its explanation."""
        if code not in self.used:
            self.used.append(code)
        self.go(ALGO_PAGES[code], TIPS[code])
        self.add(f'<rect x="{x - 22}" y="{y - 15}" width="44" height="30" rx="15" fill="#1b1b1b" stroke="{ACC}" stroke-width="1.8"/>')
        self.text(x, y + 6, code, size=12.5, fill=ACC, weight=700)
        self.end()

    def number(self, x, y, n):
        self.add(f'<circle cx="{x}" cy="{y}" r="11" fill="{ACC}"/>')
        self.text(x, y + 5, str(n), size=13, fill="#1b1b1b", weight=700)

    # ---- icons (centred at x, y, about 60 px) --------------------------------------------------------
    def human(self, x, y):
        self.add(f'<circle cx="{x}" cy="{y - 14}" r="11" fill="none" stroke="{INK}" stroke-width="2"/>'
                 f'<path d="M{x - 22} {y + 26} C{x - 22} {y + 4} {x + 22} {y + 4} {x + 22} {y + 26} Z" fill="none" '
                 f'stroke="{INK}" stroke-width="2" stroke-linejoin="round"/>')

    def tpm(self, x, y):
        self.add(f'<rect x="{x - 20}" y="{y - 20}" width="40" height="40" rx="4" fill="none" stroke="{INK}" stroke-width="2"/>')
        for k in (-12, 0, 12):
            self.add(f'<path d="M{x + k} {y - 20} v-7 M{x + k} {y + 20} v7 M{x - 20} {y + k} h-7 M{x + 20} {y + k} h7" '
                     f'stroke="{INK}" stroke-width="2"/>')
        self.text(x, y + 4, "TPM", size=11, weight=700)
        self.add(f'<circle cx="{x - 14}" cy="{y - 14}" r="2" fill="{INK}"/>')

    def fido(self, x, y):
        self.add(f'<rect x="{x - 12}" y="{y - 30}" width="24" height="16" rx="2" fill="none" stroke="{INK}" stroke-width="2"/>'
                 f'<rect x="{x - 16}" y="{y - 14}" width="32" height="44" rx="8" fill="none" stroke="{INK}" stroke-width="2"/>'
                 f'<circle cx="{x}" cy="{y + 10}" r="8" fill="none" stroke="{INK}" stroke-width="2"/>')

    def key(self, x, y, size=1.0, color=ACC):
        s = size
        self.add(f'<g transform="translate({x} {y}) scale({s})" fill="none" stroke="{color}" stroke-width="3" stroke-linecap="round" '
                 f'stroke-linejoin="round"><circle cx="-12" cy="0" r="9"/><path d="M-3 0 H18 M11 0 v7 M18 0 v7"/></g>')

    def lock(self, x, y):
        self.add(f'<g transform="translate({x} {y})" fill="none" stroke="{DIM}" stroke-width="2" stroke-linecap="round">'
                 f'<rect x="-9" y="-3" width="18" height="13" rx="2"/><path d="M-5 -3 v-4 a5 5 0 0 1 10 0 v4"/></g>')

    def document(self, x, y):
        self.add(f'<g transform="translate({x} {y})" fill="none" stroke="{INK}" stroke-width="2" stroke-linejoin="round">'
                 f'<path d="M-15 -22 H5 L15 -12 V22 H-15 Z"/><path d="M5 -22 V-12 H15"/><path d="M-8 0 H8 M-8 8 H8 M-8 16 H2" '
                 f'stroke-linecap="round"/></g>')

    def secret_card(self, x, y, w=150):
        self.box(x, y - 26, w, 52, stroke=INK, r=6, width=1.8)
        self.text(x + 12, y - 4, "user: me", size=13, anchor="start", mono=True)
        self.text(x + 12, y + 15, "pass: ••••••", size=13, anchor="start", mono=True, fill=ACC)

    # ---- output --------------------------------------------------------------------------------------
    def render(self) -> str:
        defs = (f'<defs><marker id="head-{self.name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
                f'<path d="M0 0 L10 5 L0 10 z" fill="{LINE}"/></marker>'
                f'<marker id="head-acc-{self.name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto">'
                f'<path d="M0 0 L10 5 L0 10 z" fill="{ACC}"/></marker></defs>')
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
        hint = (f'<text x="{self.w - 20}" y="{self.h - 40}" {FONT} font-size="14" fill="{DIM}" text-anchor="end" font-style="italic">'
                "rest the pointer on a monogram to see why that algorithm was chosen</text>")
        legend.append(hint)
        bg = f'<rect width="{self.w}" height="{self.h}" rx="10" fill="#1b1b1b"/>'
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}">{defs}\n{bg}\n{body}\n'
                + "\n".join(legend) + "\n</svg>\n")


def anatomy() -> str:
    """Three vertical zones. Left: what you have, the keyslots and the master key (and, at the bottom, what comes out).
    Middle: ONE block, the file, as a column of rows with their ids. Right: how each row is protected and what it holds."""
    tx, bw = 600, 250                                   # the file block
    ix = tx + bw + 44                                   # the information on the right
    shift = 70
    W, H = ix + 440 + shift, 665
    s = Svg(W, H, "anatomy")
    s.shift = shift
    rows = (130, 245, 360)                              # passphrase, TPM, security key
    rh, gap, y0 = 28, 4, 64
    table = (("-1", "public parameters", "none (plain)", "salt and key-derivation settings", 1, "security/format.md"),
             ("0", "keyslots", "AES-256-GCM", "one per way in: the master key, wrapped", 2, "security/keyslots.md"),
             ("1", "index", "AES-256-GCM", "which id holds what", 3, "security/format.md"),
             ("e07b", "decoy", "AES-256-GCM", "random content, moves at each write", 4, "security/privacy.md"),
             ("41d2", "file contents", "AES-256-GCM", "pieces of your files", 0, "using/files.md"),
             ("9a5e", "decoy", "AES-256-GCM", "random content, moves at each write", 0, "security/privacy.md"),
             ("b8f0", "file tree", "AES-256-GCM", "folders and file names", 0, "using/files.md"),
             ("2d77", "file contents", "AES-256-GCM", "pieces of your files", 0, "using/files.md"),
             ("f63c", "decoy", "AES-256-GCM", "random content, moves at each write", 0, "security/privacy.md"),
             ("c4e1", "file contents", "AES-256-GCM", "pieces of your files", 0, "using/files.md"),
             ("7b2f", "decoy", "AES-256-GCM", "random content, moves at each write", 0, "security/privacy.md"),
             ("3c91", "secrets", "AES-256-GCM", "names and their text", 0, "using/secrets.md"))
    top, bottom = y0, y0 + len(table) * (rh + gap) - gap
    rowy = [y0 + k * (rh + gap) + rh / 2 for k in range(len(table))]

    # the three zones
    s.text(60, 40, "you and your keys", size=12.5, fill=DIM, weight=700)
    s.text(tx + bw / 2, 40, "luggage.lug: one file, readable by anyone", size=12.5, fill=DIM, weight=700)
    s.text(ix, 40, "how each row is protected, and what it holds", size=12.5, fill=DIM, weight=700, anchor="start")

    # LEFT. What you have: you and the passphrase, the TPM, you and the security key
    s.go("using/passphrase.md", "Passphrase"); s.human(60, rows[0]); s.text(60, rows[0] + 52, "passphrase", size=13, fill=DIM); s.end()
    s.go("using/tpm.md", "TPM"); s.tpm(60, rows[1]); s.text(60, rows[1] + 52, "this machine", size=13, fill=DIM); s.end()
    s.human(-14, rows[2]); s.text(-14, rows[2] + 52, "you", size=13, fill=DIM)
    s.line([(14, rows[2]), (34, rows[2])], arrow=True)
    s.text(8, rows[2] - 30, "touch · PIN", size=11.5, fill=DIM)
    s.go("using/fido2.md", "Hardware key (FIDO2)"); s.fido(60, rows[2]); s.text(60, rows[2] + 52, "security key", size=13, fill=DIM); s.end()
    kx, kw = 226, 142
    for i, y in enumerate(rows, 1):
        s.go("security/keyslots.md", "Keyslots and the master key")
        s.box(kx, y - 28, kw, 56, stroke=INK, r=8)
        s.lock(kx + 24, y); s.text(kx + 40, y + 5, f"keyslot {i}", size=13, anchor="start")
        s.end()
    s.text(kx + kw / 2, rows[2] + 52, "kept in row 0", size=11.5, fill=DIM)
    ax0, ax1 = 100, kx - 2
    s.line([(ax0, rows[0]), (ax1, rows[0])], arrow=True); s.badge(165, rows[0], "A2")
    s.line([(ax0, rows[1]), (ax1, rows[1])], arrow=True); s.badge(165, rows[1], "TP")
    s.line([(ax0, rows[2]), (ax1, rows[2])], arrow=True); s.badge(139, rows[2], "HM"); s.badge(191, rows[2], "HK")
    s.line([(tx, rowy[0]), (165, rowy[0]), (165, rows[0] - 16)], arrow=True, dash="4 4")    # salt and settings of row -1
    bus = kx + kw + 34
    mx, my = bus + 80, rows[1]
    for y in rows:
        s.line([(kx + kw, y), (bus, y)], stroke=ACC)
    s.line([(bus, rows[0]), (bus, rows[2])], stroke=ACC)
    s.line([(bus, rows[1]), (mx - 33, my)], arrow="acc", stroke=ACC)
    s.badge(bus + 24, my, "AE")
    s.go("security/keyslots.md", "Keyslots and the master key")
    s.add(f'<circle cx="{mx}" cy="{my}" r="32" fill="{ACC_FILL}" stroke="{ACC}" stroke-width="2"/>')
    s.key(mx, my, size=1.0)
    s.text(mx, my + 54, "master key", size=13, fill=ACC, weight=700)
    s.text(mx, my + 70, "in memory only", size=11.5, fill=DIM)
    s.end()
    # the master key opens the index first; it says where the rest is
    s.line([(mx, my - 32), (mx, rowy[2]), (tx - 2, rowy[2])], arrow="acc", stroke=ACC)
    s.badge((mx + tx) / 2, rowy[2], "AE")

    # MIDDLE. One block: the file, a column of rows
    s.box(tx, top - 6, bw, bottom - top + 12, stroke=INK, r=10, width=2)
    for k, (rid, name, enc, desc, num, page) in enumerate(table):
        y = y0 + k * (rh + gap)
        decoy = name == "decoy"
        if k:
            s.line([(tx, y - gap / 2), (tx + bw, y - gap / 2)], stroke="#3a3a3a", width=1, dash="3 3" if decoy or table[k - 1][1] == "decoy" else None)
        s.go(page, name)
        s.text(tx + 14, y + 19, rid, size=11, fill=DIM, anchor="start", mono=True)
        s.text(tx + 76, y + 19, name, size=12, fill=DIM if decoy else INK, anchor="start")
        s.end()
        if num:
            s.number(tx + bw - 20, y + rh / 2, num)
    s.text(tx + bw / 2, bottom + 28, "ids other than -1, 0 and 1 are random,", size=11.5, fill=DIM)
    s.text(tx + bw / 2, bottom + 44, "new at every write", size=11.5, fill=DIM)

    # RIGHT. Each row's information, level with the row
    for k, (rid, name, enc, desc, num, page) in enumerate(table):
        y = y0 + k * (rh + gap)
        decoy = name == "decoy"
        s.line([(tx + bw + 4, rowy[k]), (ix - 10, rowy[k])], stroke="#3a3a3a", width=1, dash="2 4")
        s.go(page, name)
        s.text(ix, y + 19, enc, size=11.5, fill=DIM if decoy else INK, anchor="start")
        s.text(ix + 120, y + 19, desc, size=11.5, fill=DIM, anchor="start")
        s.end()

    # BOTTOM LEFT. The key and the rows give the secrets and the documents
    file_rows = [k for k, r in enumerate(table) if r[1] in ("file contents", "file tree")]
    out_file, out_secret = bottom + 52, bottom + 118
    cx0 = 250                                           # the output cards
    outer, inner = tx - 56, tx - 30                     # the two collecting lanes
    for k in file_rows:
        s.line([(tx, rowy[k]), (outer, rowy[k])], stroke=LINE)
    s.line([(outer, rowy[file_rows[0]]), (outer, out_file), (cx0 + 202, out_file)], arrow=True)
    s.badge(mx, out_file, "AE")
    s.go("using/files.md", "Files"); s.document(cx0 + 26, out_file - 12); s.document(cx0 + 68, out_file); s.text(cx0 + 106, out_file + 4, "documents", size=13, anchor="start"); s.end()
    s.line([(tx, rowy[-1]), (inner, rowy[-1]), (inner, out_secret), (cx0 + 162, out_secret)], arrow=True)
    s.badge(mx, out_secret, "AE")
    s.go("using/secrets.md", "Secrets"); s.secret_card(cx0, out_secret); s.text(cx0 + 76, out_secret + 38, "secrets", size=13, fill=DIM); s.end()
    s.line([(mx, my + 86), (mx, out_secret)], stroke=ACC, dash="2 6", width=2.2)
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
    s.go("security/format.md", "File format")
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
