#!/usr/bin/env python3
"""Screenshots of the web GUI (`cl gui`) for the manual's front page, made for real.

    python3 doc/manual/tools/gui/shots.py [OUT_DIR] [STAGE ...]   # default OUT_DIR: doc/manual/content/assets/gui

Starts a throw-away GUI server of this checkout on a free port, with HOME and the XDG directories in a temporary folder
(the real ~/.config/cryptoluggage, any real luggage, the real TPM and any real security key are never touched), drives
headless Chromium through the DevTools protocol (shots.js; Node 22 or later for its built-in WebSocket) along the stages
of the front page, and writes a few PNGs per stage. Only dummy data. The TPM is the test suite's software stand-in
(test/fake_tpm2) and the security key its software authenticator (test/fake_fido2.py): the pages are the real ones, the
chips are not, as with the CLI examples' `@fido2`.
Needs: chromium (or $CHROMIUM), node; pngquant or optipng shrink the result when present.
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
FAKE_HOST = "laptop"           # the host name the CLI examples show too (cl_hooks.FAKE_HOST)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    args = sys.argv[1:]
    out = Path(args.pop(0) if args and os.sep in args[0] else HERE.parents[1] / "content" / "assets" / "gui").resolve()
    stages = args
    out.mkdir(parents=True, exist_ok=True)
    chromium = os.environ.get("CHROMIUM") or shutil.which("chromium") or shutil.which("chromium-browser") \
        or shutil.which("google-chrome")
    if not chromium or not shutil.which("node"):
        sys.exit("gui shots: needs chromium and node on PATH")
    # A short, fixed name: the pictures show the paths of the files (Dir and Files import), and a random temporary
    # folder would be in every one of them.
    tmp = Path("/tmp/cl-demo")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir()
    try:
        home = tmp / "home"
        docs = home / "Documents"
        docs.mkdir(parents=True)
        for var, sub in (("HOME", ""), ("XDG_CONFIG_HOME", ".config"), ("XDG_STATE_HOME", ".local/state"),
                         ("XDG_DATA_HOME", ".local/share"), ("XDG_CACHE_HOME", ".cache")):
            os.environ[var] = str(home / sub) if sub else str(home)
        os.environ.update({
            "CRYPTOLUGGAGE_ANCHOR_DIR": str(tmp / "anchor"), "CRYPTOLUGGAGE_RUNTIME_DIR": str(tmp / "runtime"),
            "CRYPTOLUGGAGE_NO_UPDATE_CHECK": "1", "CRYPTOLUGGAGE_NO_TRAY": "1", "CRYPTOLUGGAGE_NO_FIDO2": "",
            "CRYPTOLUGGAGE_NO_TPM": "", "CRYPTOLUGGAGE_TPM_BACKEND": "direct",
            "CRYPTOLUGGAGE_TPMD_TOOLDIR": str(REPO / "test" / "fake_tpm2"),
        })
        (tmp / "runtime").mkdir(mode=0o700)
        (docs / "notes.txt").write_text("Meeting notes\n\n- renew the passport\n- back up luggage.lug\n")
        (docs / "report.txt").write_text("Release notes: version 2 is out.\n")
        shutil.copy(HERE.parents[1] / "content" / "assets" / "cryptoluggage.png", docs / "cryptoluggage.png")
        # the manual's sample data (content/assets/examples): a csv of secrets, and a folder of files for "Dir"
        shutil.copy(HERE.parents[1] / "content" / "assets" / "examples" / "secrets.csv", docs / "more-secrets.csv")
        archive = docs / "archive"
        for rel, text in (("contracts/lease.txt", "Lease: 12 months, renewable.\n"), ("contracts/insurance.txt", "Car insurance: policy 0042.\n"),
                          ("keys/server.pem", "Server key (a placeholder, not a real key).\n")):
            (archive / rel).parent.mkdir(parents=True, exist_ok=True)
            (archive / rel).write_text(text)
        (archive / "photos").mkdir()
        shutil.copy(HERE.parents[1] / "content" / "assets" / "lock.png", archive / "photos" / "lock.png")

        import platform
        platform.node = socket.gethostname = lambda *a: FAKE_HOST
        sys.path[:0] = [str(REPO), str(REPO / "test")]
        from cryptoluggage import boot_media, web
        from cryptoluggage.luggage import Luggage
        from fake_fido2 import FakeCtap2Device
        boot_media.bootable_external_drives = lambda *a, **k: []           # whatever is plugged into this machine

        def chooser(start=None, folder=False, any_file=False, save_name=None, title=None, multiple=False):
            """The system's file chooser would open a window on the machine this runs on: say what it would pick."""
            picked = [str(docs / "notes.txt"), str(docs / "cryptoluggage.png")]
            if save_name:
                return {"path": str(docs / save_name)}
            if folder and title == "Folder to import":
                return {"path": str(docs / "archive")}
            return {"paths": picked} if multiple else {"path": str(docs) if folder else picked[0]}
        web.choose_file = chooser

        # The GUI's own luggage: no passphrase, so the pictures begin at its front page.
        webui = home / ".config" / "cryptoluggage" / "webui.lug"
        webui.parent.mkdir(parents=True, mode=0o700)
        Luggage.create_new(str(webui), bytearray()).close()
        key = FakeCtap2Device(product_name="YubiKey 5 NFC", pin="1234")
        port = free_port()
        app = web.App(port=port, webui_path=str(webui), root=str(docs), log=open(os.devnull, "w"), fido2_device=key)
        httpd = web.WebServer(app)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        cdp_port = free_port()
        browser = subprocess.Popen([chromium, "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                                    "--password-store=basic", "--use-mock-keychain",
                                    f"--remote-debugging-port={cdp_port}", f"--user-data-dir={tmp / 'profile'}",
                                    "--window-size=1100,860", "about:blank"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            done = subprocess.run(["node", str(HERE / "shots.js"), str(port), str(cdp_port), str(out), *stages],
                                  timeout=1500)
        finally:
            browser.terminate()
            httpd.shutdown()
        if done.returncode:
            return done.returncode
        pngs = sorted(out.glob("gui-*.png"))
        if shutil.which("pngquant"):
            subprocess.run(["pngquant", "--force", "--skip-if-larger", "--ext", ".png", "--quality", "70-95",
                            *map(str, pngs)], check=False)
        if shutil.which("optipng"):
            subprocess.run(["optipng", "-quiet", "-o2", *map(str, pngs)], check=False)
        for p in pngs:
            print(f"{p.relative_to(REPO) if p.is_relative_to(REPO) else p}  {p.stat().st_size // 1024} KiB")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
