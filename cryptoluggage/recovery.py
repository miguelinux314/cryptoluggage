"""Recovery codes: a machine-generated, high-entropy passphrase meant to be printed and kept
somewhere physically safe (see `key add-recovery`).

Mechanically a recovery code is an ordinary passphrase keyslot whose passphrase is the
canonical code below, so nothing new exists in the file format: it opens the Luggage through the
normal passphrase prompt, and is revoked like any passphrase keyslot.

Format: 32 characters of Crockford base32 (0-9 A-Z without I, L, O, U) = 160 bits of entropy,
shown in eight groups of four, followed by a 4-character check group. The check group is a
typo detector only (20 bits of a SHA-256 of the code), it is not secret and adds no strength.
Entry is forgiving: case, spaces and dashes are ignored, O reads as 0 and I/L as 1, and the
check group may be left out.
"""

import hashlib
import secrets

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CODE_LENGTH = 32
GROUP_LENGTH = 4
CHECK_LENGTH = 4
_CHECK_DOMAIN = b"cryptoluggage-recovery-code-v1:"
_CONFUSABLE = {"O": "0", "I": "1", "L": "1"}


def generate() -> str:
    """:return: a fresh canonical code (32 characters of ALPHABET, 160 random bits)."""
    return "".join(ALPHABET[secrets.randbelow(len(ALPHABET))] for _ in range(CODE_LENGTH))


def check_group(code: str) -> str:
    """:return: the 4-character typo-detection group of a canonical code."""
    digest = hashlib.sha256(_CHECK_DOMAIN + code.encode("ascii")).digest()
    value = int.from_bytes(digest[:3], "big") >> 4  # 20 bits
    return "".join(ALPHABET[(value >> shift) & 31] for shift in (15, 10, 5, 0))


def groups(text: str) -> list:
    return [text[i:i + GROUP_LENGTH] for i in range(0, len(text), GROUP_LENGTH)]


def format_code(code: str) -> str:
    """:return: the code as shown to a human: 'XXXX-XXXX-...' (eight groups)."""
    return "-".join(groups(code))


def parse_entered(text: str):
    """Interpret what a human typed as a recovery code.

    :return: (code, status) with status one of "ok" (code is the canonical code, the check
      group was present and correct), "no-check" (code is canonical, no check group typed),
      "typo" (looks like a code but its check group does not match; code is None), or "no"
      (does not look like a recovery code at all; code is None).
    """
    cleaned = "".join(ch for ch in text.upper() if ch not in " \t-_")
    cleaned = "".join(_CONFUSABLE.get(ch, ch) for ch in cleaned)
    if len(cleaned) not in (CODE_LENGTH, CODE_LENGTH + CHECK_LENGTH):
        return None, "no"
    if any(ch not in ALPHABET for ch in cleaned):
        return None, "no"
    code = cleaned[:CODE_LENGTH]
    if len(cleaned) == CODE_LENGTH:
        return code, "no-check"
    if cleaned[CODE_LENGTH:] != check_group(code):
        return None, "typo"
    return code, "ok"
