"""Never run on Windows, and not run by any workflow (tools/image_e2e.py is what tests the built program). What the Windows build is checked with after it is built or installed: no passphrase
prompt, no hardware, no browser. Exit status 0 when every step works; each step prints a line.

    python container/windows/smoke.py            (the installed package)
"""
import contextlib
import os
import subprocess
import sys
import tempfile

import cryptoluggage
from cryptoluggage import hostos


def step(text):
    print(f"ok  {text}", flush=True)


def main() -> int:
    assert hostos.is_windows() == (os.name == "nt"), "hostos disagrees with os.name"
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "smoke.lug")
        luggage = cryptoluggage.Luggage.create_new(path, bytearray(b"smoke test passphrase 1234"), low_memory=True)
        step("a luggage is created (low-memory key derivation)")
        luggage.secrets["site/user"] = "hunter2"
        with open(os.path.join(folder, "a.txt"), "wb") as handle:
            handle.write(b"line one\r\nline two\n")
        luggage.encrypted_fs.insert_disk_file("/docs/a.txt", os.path.join(folder, "a.txt"))
        stored = luggage.encrypted_fs.root.children["docs"].children["a.txt"]
        assert stored.path == "/docs/a.txt", stored.path
        step("a secret and a file are stored; the stored path is /docs/a.txt")
        result = luggage.compact(force=True)
        if hostos.is_windows():
            assert not result["compacted"] and "Windows" in result["unsupported"], result
            step("compaction says it is not available")
        else:
            step("compaction ran (only Windows skips it)")
        luggage.close()

        reopened = cryptoluggage.Luggage(path=path, passphrase=bytearray(b"smoke test passphrase 1234"),
                                         try_fido2=False, try_tpm=False)
        assert reopened.secrets["site/user"] == "hunter2"
        out = os.path.join(folder, "out", "a.txt")
        reopened.encrypted_fs.export("/docs/a.txt", out)
        with open(out, "rb") as handle:
            assert handle.read() == b"line one\r\nline two\n", "the file did not come back byte for byte"
        step("reopened with the passphrase; the file is extracted byte for byte (CRLF kept)")
        try:
            os.chmod(out, 0o600)
            step("0600 is accepted (not enforced)")
        finally:
            reopened.close()

        if hostos.is_windows():
            from cryptoluggage import tpm_keyslot
            assert tpm_keyslot.select_backend() is None
            step("no TPM backend")

    for arguments in (["--help"], ["gui", "--help"], ["tpm", "info"]):
        done = subprocess.run([sys.executable, "-m", "cryptoluggage", *arguments], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)
        assert done.returncode == 0, (arguments, done.returncode, done.stdout[-400:], done.stderr[-400:])
        step(f"cl {' '.join(arguments)}")
    print("all steps passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
