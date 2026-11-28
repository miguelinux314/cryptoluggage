"""How published_3.1.4.lug and published_3.0.3_pickled.lug were made. NOT run by the test suite.

Run it with the PUBLISHED release installed from PyPI in its own virtualenv, never with this source tree:

    python -m venv /tmp/cl314 && /tmp/cl314/bin/pip install cryptoluggage==3.1.4
    /tmp/cl314/bin/python -I make_published_3x_fixtures.py published_3.1.4.lug

    python -m venv /tmp/cl303 && /tmp/cl303/bin/pip install cryptoluggage==3.0.3
    /tmp/cl303/bin/python -I make_published_3x_fixtures.py published_3.0.3_pickled.lug

The contents are described again, independently, in test/test_upgrade_published_3x.py. The only liberty taken
is a cheap PBKDF2 iteration count (stored in the file, so any reader honours it), to keep the tests fast.
"""
import io
import os
import sys

import cryptoluggage
from cryptoluggage import luggage as old

PASSPHRASE = "fixture-test-password-3x"
ITERATIONS = 1000


def pattern(size):
    """Deterministic, non-repeating-per-block filler."""
    return b"".join(i.to_bytes(4, "big") for i in range(size // 4 + 1))[:size]


def main(path):
    # (salt=None, iterations=...) - the published class itself, only with another default.
    old.LuggageParams.__init__.__defaults__ = (None, ITERATIONS)
    lug = cryptoluggage.Luggage.create_new(path, PASSPHRASE)
    for name, value in {
            "plain": "user: me\npass: hunter2",
            "empty-value": "",
            "": "empty name",
            "0": "digit name",
            "  spaced name  ": "  \t surrounding whitespace \t \n\n",
            "multi\nline name": "a\r\nb\rc\n",
            "controls": "".join(map(chr, range(32))) + "\x7f\x85  ",
            "unicode héllo 日本語 \U0001f511": "héllo wörld 日本語 \U0001f995",
            "é": "NFC name",
            "é": "NFD name",
            "quo\"tes'and\\backslash": "\\\"'`$(x);,",
            "secrets": "same as an internal item id",
            "tree": "same as an internal item id",
            "long": "0123456789" * 1000}.items():
        lug.secrets[name] = value

    fs = lug.encrypted_fs
    for vpath, data in {
            "/empty.bin": b"",
            "/a/b/c/d/nested.txt": b"nested",
            "/names/héllo 日本語 \U0001f995.txt": b"unicode name",
            "/names/é.txt": b"NFC",
            "/names/é.txt": b"NFD",
            "/names/ lead and trail ": b"spaces",
            "/names/.hidden": b"hidden",
            "/names/new\nline": b"newline in name",
            "/names/back\\slash": b"backslash in name",
            "/names/tree": b"same as an internal item id",
            "/sizes/one-node": pattern(3900),
            "/sizes/chained": pattern(20000),
            "/odd/..": b"a file literally named dot-dot"}.items():
        fs[vpath] = io.BytesIO(data)
    fs["/gone/file"] = io.BytesIO(b"deleted before saving")
    del fs["gone"]
    fs["/emptied/file"] = io.BytesIO(b"deleted before saving")
    del fs["/emptied/file"]
    fs.dir_from_path("/made/empty", create=True)
    fs._replace_root_dumps(cursor=lug.db_conn.cursor(), commit=True)
    lug.close()
    print(f"written {path} ({os.path.getsize(path)} bytes)")


if __name__ == "__main__":
    main(sys.argv[1])
