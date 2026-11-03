"""Let the manual's `cl tpm install` example run to its end without touching any system (documentation only).

The real command checks for Debian/systemd and the TPM device group, prints what it will do and the root script, asks for
a typed INSTALL, and then hands the script to `/usr/bin/sudo`. The docs sandbox (a container, no systemd, no TPM, no
sudo) cannot do any of that, so, only when CL_DOCS_FAKE_TPM_INSTALL is set, ``install()``:

  - makes the environment checks pass (systemd tools present, /run/systemd/system exists, TPM device group `tss`,
    invoking user `user`),
  - and answers the one privileged call, `/usr/bin/sudo ...`, with "exit status 0" WITHOUT running it.

Everything the user sees before that point is the real code's real output. Nothing here can run a privileged
command: a `subprocess.run` of anything but sudo goes through untouched, and sudo is never executed. The
cryptoluggage package knows nothing about this module.
"""
import os
import shutil
import subprocess


def install() -> None:
    if not os.environ.get("CL_DOCS_FAKE_TPM_INSTALL"):
        return
    real_run, real_which, real_isdir = subprocess.run, shutil.which, os.path.isdir

    def run(args, *a, **k):
        if isinstance(args, (list, tuple)) and args and args[0] == "/usr/bin/sudo":
            return subprocess.CompletedProcess(args, 0)          # never executed
        return real_run(args, *a, **k)

    subprocess.run = run
    shutil.which = lambda name, *a, **k: ("/usr/bin/" + name) if name in ("systemd-sysusers", "systemctl") \
        else real_which(name, *a, **k)
    os.path.isdir = lambda p: True if p == "/run/systemd/system" else real_isdir(p)
    from cryptoluggage.tpmd import units
    units.device_group_name = lambda: "tss"
    units.invoking_username = lambda: "user"
