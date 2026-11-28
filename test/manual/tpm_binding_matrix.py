#!/usr/bin/env python3
"""Manual check of the TPM keyslot bindings across two boots of the same machine.

  prepare DIR   on the installed system: creates four throwaway luggages in DIR (a USB stick), each with a TPM keyslot
                as its only way in, checks that all of them open in this boot, and writes DIR/run.sh.
  check DIR     from a live system on the same machine (DIR/run.sh calls it): tries to open each of them.

The luggages are throwaway (random passphrase, removed once the TPM keyslot is enrolled) and hold one dummy secret.
The local TPM keys of the persistent slots travel in DIR/config, as if the live system had read them from the installed
disk, so that only the TPM decides. The key of the session slot is NOT copied: it lives in tmpfs and a reboot loses it.
"""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

# name -> (bind, session, expected from the live system)
MATRIX = {
    "control": ("none", False, "OPEN"),     # no boot binding: proves TPM access works from the live system
    "machine": ("machine", False, "OPEN"),  # firmware, PCR 0-3
    "os": ("os", False, "REFUSED"),         # boot chain, PCR 4,7
    "session": ("none", True, "REFUSED"),   # its local key was in tmpfs
}
PCRS = (0, 1, 2, 3, 4, 7)
SECRET_NAME = "probe"

RUN_SH = """#!/bin/sh
# Run from a LIVE system booted on the same machine:   sh run.sh
# Needs network. Installs tpm2-tools and python3-venv in the live system, then asks sudo to read the TPM.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
sudo apt-get update
sudo apt-get install -y tpm2-tools python3-venv
WORK=$(mktemp -d)
cp -r "$HERE/src" "$WORK/src"
python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q "$WORK/src"
sudo env CRYPTOLUGGAGE_TPM_BACKEND=direct CRYPTOLUGGAGE_NO_UPDATE_CHECK=1 \\
    "$WORK/venv/bin/python" -I "$HERE/tpm_binding_matrix.py" check "$HERE"
"""


def read_pcrs() -> dict:
    values = {}
    for index in PCRS:
        try:
            values[str(index)] = Path(f"/sys/class/tpm/tpm0/pcr-sha256/{index}").read_text().strip().lower()
        except OSError:
            values[str(index)] = None
    return values


def boot_hash():
    try:
        return hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes().strip()).hexdigest()
    except OSError:
        return None


def use_state_dir(config_dir: Path) -> None:
    os.environ["XDG_CONFIG_HOME"] = str(config_dir)
    os.environ.pop("CRYPTOLUGGAGE_ANCHOR_DIR", None)
    os.environ["CRYPTOLUGGAGE_NO_UPDATE_CHECK"] = "1"


def try_open(path: Path):
    """(True, None) if the TPM keyslot opens the luggage and the dummy secret reads back, else (False, reason)."""
    from cryptoluggage import Luggage, BadPasswordOrCorruptedException
    try:
        with Luggage(path=str(path), passphrase=None, try_tpm=True, try_fido2=False) as lug:
            if lug.secrets[SECRET_NAME] != path.stem:
                return False, "opened, but the dummy secret is wrong"
        return True, None
    except BadPasswordOrCorruptedException as ex:
        return False, getattr(ex, "tpm_failure_reason", None) or str(ex)
    except Exception as ex:  # one broken case must not hide the other three
        return False, f"{type(ex).__name__}: {ex}"


def prepare(target: Path) -> int:
    import cryptoluggage
    from cryptoluggage import Luggage
    from cryptoluggage.tpm_keyslot import Tpm2Factor

    source = Path(cryptoluggage.__file__).resolve().parent.parent
    if not (source / "pyproject.toml").is_file():
        print(f"cryptoluggage must come from a source checkout (no pyproject.toml in {source}).")
        return 1
    if target.exists() and any(target.iterdir()):
        print(f"{target} exists and is not empty. Give a new directory.")
        return 1
    target.mkdir(parents=True, exist_ok=True)
    use_state_dir(target.resolve() / "config")

    for name, (bind, session, _) in MATRIX.items():
        path = target / f"{name}.lug"
        print(f"Creating {path.name} ...", flush=True)
        with Luggage.create_new(path=str(path), passphrase=secrets.token_urlsafe(32),
                                argon2_memory_cost_kib=65536, argon2_time_cost=1) as lug:
            lug.secrets[SECRET_NAME] = name
            passphrase_slots = [slot["slot_id"] for slot in lug.list_keyslots()]
            lug.enroll_keyslot(Tpm2Factor(bind=bind, session=session))
            for slot_id in passphrase_slots:
                lug.revoke_keyslot(slot_id)

    print("\nSame boot, every one must open:")
    all_open = True
    for name in MATRIX:
        opened, reason = try_open(target / f"{name}.lug")
        all_open &= opened
        print(f"  {name:8} {'OPEN' if opened else 'REFUSED: ' + reason}")
    if not all_open:
        print("\nNOT READY: fix this before booting the live system.")
        return 1

    src = target / "src"
    src.mkdir()
    shutil.copytree(source / "cryptoluggage", src / "cryptoluggage",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for filename in ("pyproject.toml", "setup.py", "README.md", "LICENSE"):
        shutil.copyfile(source / filename, src / filename)
    shutil.copyfile(Path(__file__).resolve(), target / "tpm_binding_matrix.py")
    (target / "run.sh").write_text(RUN_SH)
    (target / "prepared.json").write_text(json.dumps({"boot": boot_hash(), "pcrs": read_pcrs()}, indent=2))
    os.sync()
    print(f"\nREADY in {target}. Power off, boot the live system on this machine and run:  sh run.sh")
    return 0


def check(bundle: Path, same_boot: bool) -> int:
    prepared = json.loads((bundle / "prepared.json").read_text())
    if not same_boot and prepared["boot"] is not None and prepared["boot"] == boot_hash():
        print("This is the same boot as `prepare`, so the test would mean nothing. Boot the live system first.")
        return 1

    lines = []

    def say(text=""):
        print(text, flush=True)
        lines.append(text)

    now = read_pcrs()
    say("PCR values compared with the installed system:")
    for index, before in prepared["pcrs"].items():
        state = "unknown" if None in (before, now.get(index)) else ("same" if before == now[index] else "CHANGED")
        say(f"  PCR {index}: {state}")

    say("\nOpening each luggage:")
    all_expected = True
    # work on copies: the bundle stays as prepared, so the check can be run again
    with tempfile.TemporaryDirectory(prefix="cl-tpm-matrix-") as scratch:
        scratch = Path(scratch)
        shutil.copytree(bundle / "config", scratch / "config")
        use_state_dir(scratch / "config")
        for name, (_, _, expected) in MATRIX.items():
            shutil.copyfile(bundle / f"{name}.lug", scratch / f"{name}.lug")
            opened, reason = try_open(scratch / f"{name}.lug")
            got = "OPEN" if opened else "REFUSED"
            all_expected &= got == expected
            say(f"  {name:8} {got:8} expected {expected:8} {'ok' if got == expected else '<-- UNEXPECTED'}"
                + ("" if opened else f"\n           reason: {reason}"))

    say("\nRESULT: " + ("PASS" if all_expected else "NOT AS EXPECTED (keep this output)"))
    try:
        (bundle / "result.txt").write_text("\n".join(lines) + "\n")
        os.sync()
        print(f"Saved to {bundle / 'result.txt'}")
    except OSError as ex:
        print(f"Could not save the result ({ex}): take a photo of this screen.")
    return 0 if all_expected else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("prepare", "check"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--same-boot", action="store_true", help=argparse.SUPPRESS)  # for testing this script
    args = parser.parse_args(argv)
    if args.action == "prepare":
        return prepare(args.directory)
    return check(args.directory.resolve(), args.same_boot)


if __name__ == "__main__":
    sys.exit(main())
