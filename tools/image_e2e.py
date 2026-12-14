"""End-to-end check of a built `cl` (the AppImage, cl.exe, the macOS program): one-shot commands only, on a throwaway
Luggage, with the passphrase piped in. No security key or TPM is needed.

    python tools/image_e2e.py PATH_TO_CL [ARGS_BEFORE_THE_COMMAND...]

It exits with a non-zero status at the first thing that does not work.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

PASSPHRASE = "a throwaway passphrase for the image test 42"
SECRET = "pass: s3cr3t-value-of-the-image-test"


def check(condition, what, output=""):
    if not condition:
        sys.exit(f"FAILED: {what}\n{output}")
    print(f"ok: {what}")


def main(argv):
    if not argv:
        sys.exit(__doc__)
    program = os.path.abspath(argv[0]) if os.path.exists(argv[0]) else argv[0]
    command = [program] + argv[1:]
    work = tempfile.mkdtemp(prefix="cl-e2e-")
    env = dict(os.environ, HOME=work, USERPROFILE=work, APPDATA=os.path.join(work, "appdata"),
               LOCALAPPDATA=os.path.join(work, "localappdata"), CRYPTOLUGGAGE_ANCHOR_DIR=os.path.join(work, "anchor"),
               CRYPTOLUGGAGE_NO_TRAY="1", APPIMAGE_EXTRACT_AND_RUN="1")

    def cl(*args, lines=(PASSPHRASE,), fails=False):
        """Run one `cl` command, with `lines` on its stdin, and give what it printed."""
        done = subprocess.run(command + list(args), input="".join(line + "\n" for line in lines).encode(), env=env,
                              cwd=work, capture_output=True, timeout=600,
                              start_new_session=os.name != "nt")     # no terminal: the passphrase is read from stdin
        output = (done.stdout + done.stderr).decode("utf-8", "replace")
        check((done.returncode != 0) == fails, f"cl {' '.join(args)}" + (" is refused" if fails else ""), output)
        return output

    def write(name, data):
        path = os.path.join(work, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def read(path):
        with open(path, "rb") as handle:
            return handle.read()

    try:
        output = cl("info", lines=())
        check(re.search(r"FIDO2 key support\s*:\s*available", output), "security-key support loads", output)

        lug = os.path.join(work, "e2e.lug")
        cl("create", lug, lines=(PASSPHRASE, PASSPHRASE))
        check(os.path.getsize(lug) > 0, "the Luggage file exists")

        cl("secret", "import", lug, write("secrets.csv", f'key,value\nmail,"{SECRET}"\nold,x\n'.encode()))
        check("mail" in cl("secret", "ls", lug), "the secret is listed")
        check(SECRET in cl("secret", "cat", lug, "mail"), "the secret reads back")
        cl("secret", "mv", lug, "mail", "email")
        check(SECRET in cl("secret", "cat", lug, "email"), "the renamed secret reads back")
        cl("secret", "rm", lug, "old", lines=(PASSPHRASE, "y"))
        check(not re.search(r"\bold\b", cl("secret", "ls", lug)), "the removed secret is gone")

        data = os.urandom(3 * 1024 * 1024)
        cl("file", "import", lug, write("blob.bin", data), "/blob.bin")
        check("blob.bin" in cl("file", "ls", lug), "the file is listed")
        out = os.path.join(work, "blob.out")
        cl("file", "extract", lug, "/blob.bin", out)
        check(read(out) == data, "the extracted file is identical")

        cl("key", "list", lug)
        cl("check", lug)
        cl("compact", lug)
        copy = os.path.join(work, "copy.lug")
        new = "another throwaway passphrase, for the copy 42"
        cl("backup", lug, copy, lines=(PASSPHRASE, new, new))
        check(SECRET in cl("secret", "cat", copy, "email", lines=(new,)), "the backup reads back")
        output = cl("secret", "cat", lug, "email", lines=("not the passphrase",), fails=True)
        check(SECRET not in output, "a wrong passphrase shows nothing", output)
        print("The image works end to end.")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main(sys.argv[1:])
