"""The printable recovery sheet (see `key add-recovery`): a one-page A4 PDF with the code in
large type, a QR of it, and the risk statement. Needs the optional `fpdf2` package
(`pip install cryptoluggage[pdf]`); imported lazily so nothing else depends on it.

Optional password protection uses the PDF standard security handler with AES-256 (ISO
32000-2, "PDF 2.0", revision 6): the viewer asks for the password before showing anything.
The owner password is random and thrown away, so the document's permissions cannot be lifted
by anyone (printing stays allowed). This is a second lock on a piece of paper, not a
substitute for storing the printout safely: a weak password still falls to an offline guess.
"""

import datetime
import secrets

import qrcode

from cryptoluggage import recovery

RISK_TEXT = (
    "Whoever holds this sheet can open this luggage, with no other password. Store it like a "
    "spare key or a passport: printed on paper, physically separate from this computer, and "
    "never photographed, emailed or synced to a cloud drive. If it is ever lost or exposed, "
    "remove this key right away (below) while you still have another way in.")


class PdfNotAvailable(Exception):
    """fpdf2 is not installed."""


def pdf_available() -> bool:
    try:
        import fpdf  # noqa: F401
    except ImportError:
        return False
    return True


def build(code: str, luggage_name: str, key_label: str, slot_id: str,
          created: datetime.datetime = None, pdf_password: str = None) -> bytes:
    """:param code: the canonical code (see cryptoluggage.recovery).
    :param pdf_password: if given (non-empty), encrypt the PDF with it (AES-256).
    :return: the PDF file's bytes.
    :raises PdfNotAvailable: if fpdf2 is not installed.
    """
    try:
        from fpdf import FPDF
        from fpdf.enums import EncryptionMethod, AccessPermission
    except ImportError as ex:
        raise PdfNotAvailable(
            "PDF output needs the optional fpdf2 package: pip install 'cryptoluggage[pdf]'"
        ) from ex

    created = created or datetime.datetime.now(datetime.timezone.utc)
    pdf = FPDF(unit="mm", format="A4")
    pdf.set_title("cryptoluggage recovery code")
    pdf.set_creator("cryptoluggage")
    if pdf_password:
        pdf.set_encryption(owner_password=secrets.token_hex(32), user_password=pdf_password,
                           encryption_method=EncryptionMethod.AES_256,
                           permissions=AccessPermission.PRINT_LOW_RES
                           | AccessPermission.PRINT_HIGH_RES)
    pdf.add_page()
    pdf.set_auto_page_break(False)
    left, width = 20, 170

    pdf.set_font("Helvetica", "B", 22)
    pdf.set_xy(left, 20)
    pdf.cell(width, 10, "cryptoluggage recovery code")
    pdf.set_font("Helvetica", "", 11)
    pdf.set_xy(left, 31)
    pdf.cell(width, 6, "A spare way to open one encrypted luggage. Keep it safe.")

    # Risk box first: it is the most important thing on the page.
    pdf.set_draw_color(180, 0, 0)
    pdf.set_line_width(0.8)
    pdf.rect(left, 42, width, 34)
    pdf.set_text_color(160, 0, 0)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_xy(left + 4, 45)
    pdf.cell(width - 8, 6, "READ THIS: this sheet is a key")
    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Helvetica", "", 10.5)
    pdf.set_xy(left + 4, 52)
    pdf.multi_cell(width - 8, 5.2, RISK_TEXT)

    # The code, two lines of four groups, then the check group.
    pdf.set_font("Courier", "B", 20)
    code_groups = recovery.groups(code)
    for row, first in enumerate((0, 4)):
        pdf.set_xy(left, 88 + row * 13)
        pdf.cell(width, 11, "  ".join(code_groups[first:first + 4]))
    pdf.set_font("Helvetica", "", 10)
    pdf.set_xy(left, 116)
    pdf.cell(28, 6, "Check group:")
    pdf.set_font("Courier", "B", 14)
    pdf.cell(30, 6, recovery.check_group(code))
    pdf.set_font("Helvetica", "I", 9)
    pdf.cell(width - 58, 6, "(only catches typos; it is not part of the secret)")

    # QR of the canonical code, drawn as vector squares.
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=0)
    qr.add_data(code)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    module = 1.5
    quiet = 4 * module
    side = len(matrix) * module
    qr_x, qr_y = left + width - side - quiet, 128
    pdf.set_fill_color(0, 0, 0)
    for r, line in enumerate(matrix):
        for c, dark in enumerate(line):
            if dark:
                pdf.rect(qr_x + c * module, qr_y + quiet + r * module, module, module, style="F")

    # Details and instructions, left of the QR.
    pdf.set_text_color(0, 0, 0)
    y = 130
    for title, value in (("Luggage file", luggage_name), ("Key label", key_label),
                         ("Key id", slot_id),
                         ("Created (UTC)", created.strftime("%Y-%m-%d %H:%M"))):
        pdf.set_xy(left, y)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(30, 6, title)
        pdf.set_font("Courier", "", 10)
        pdf.cell(80, 6, value[:48])
        y += 7

    pdf.set_xy(left, 168)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(width, 7, "How to use it")
    pdf.set_font("Helvetica", "", 10.5)
    pdf.set_xy(left, 176)
    pdf.multi_cell(
        width, 5.4,
        "1. Run:  cl open <luggage file>\n"
        "2. When asked for the passphrase, type the code above. Capitals, small letters, "
        "spaces and dashes do not matter, and the check group may be left out. Scanning the "
        "QR gives the same code.\n"
        "3. To remove this key later:  cl key remove-passphrase " + slot_id + "\n\n"
        "It is a normal passphrase key of 160 random bits: it cannot be guessed, and nothing "
        "else is needed to open the luggage. If this file is encrypted, the PDF viewer asks "
        "for the password chosen when it was made.")

    pdf.set_font("Helvetica", "I", 8.5)
    pdf.set_xy(left, 270)
    pdf.cell(width, 5, "Generated by cryptoluggage. The code exists only on this sheet: it is "
                       "not stored anywhere else.")
    return bytes(pdf.output())
