#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""External drives this computer's firmware could try to start from, for the TPM keyslot's warnings.

A bootable drive that is plugged in while the computer starts can change what the firmware measures into the TPM (the
PCRs), and a PCR-bound slot opens only with the measurements it was sealed to. What counts is what was plugged in at
the last start, which cannot be asked afterwards: this lists what is plugged in now.

No root needed: only what `lsblk` reports. No drive is opened or mounted, no directory of one is read.

    python3 -m cryptoluggage.boot_media        # the same list, as JSON
"""
import json
import re
import subprocess
import sys

LSBLK_COLUMNS = "PATH,TYPE,TRAN,RM,HOTPLUG,SIZE,MODEL,FSTYPE,PTTYPE,PARTTYPE,PARTFLAGS,MOUNTPOINTS"
LSBLK_TIMEOUT_SECONDS = 5
# Typed to confirm a PCR-bound enrolment while enrolment_warning() has something to say, instead of the usual word.
CONFIRM_WORD = "BOOTUSB"

# The words of both warnings that a screen should set apart (bold, accent colour), so they do not read as boilerplate.
HEADLINE = re.compile(r"(?:possibly )?bootable drive plugged in", re.IGNORECASE)

_EFI_SYSTEM_PARTITION = ("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "0xef")      # GPT, MBR
_SYSTEM_MOUNTS = {"/", "/boot", "/boot/efi", "/usr"}


def _run_lsblk() -> str:
    return subprocess.run(["lsblk", "--json", "--output", LSBLK_COLUMNS], capture_output=True, text=True,
                          errors="replace", timeout=LSBLK_TIMEOUT_SECONDS, check=True).stdout


def _printable(text, limit: int = 40) -> str:
    """A drive names itself: nothing but printable characters of that reaches a terminal or a page."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(text or "")).split())[:limit]


def _tree(node: dict):
    yield node
    for child in node.get("children") or []:
        yield from _tree(child)


def _is_external(drive: dict) -> bool:
    return (drive.get("type") in ("disk", "rom")
            and (drive.get("tran") == "usb" or bool(drive.get("rm"))
                 or (drive.get("tran") == "mmc" and bool(drive.get("hotplug")))))


def _signs(drive: dict) -> tuple:
    """(signs that it boots, signs that it may)."""
    certain, possible = [], []
    for node in _tree(drive):
        if str(node.get("parttype") or "").lower() in _EFI_SYSTEM_PARTITION:
            certain.append("EFI system partition")
        flags = str(node.get("partflags") or "")
        if str(node.get("pttype") or "").lower() == "dos" and flags.startswith("0x") and int(flags, 16) & 0x80:
            certain.append("partition marked bootable")
        kind = str(node.get("fstype") or "").lower()
        if kind == "iso9660":
            possible.append("ISO 9660 image, as on live and installer media")
        elif kind == "vfat":
            possible.append("FAT file system, which boots if it holds an EFI loader (not looked at)")
    return list(dict.fromkeys(certain)), list(dict.fromkeys(possible))


def bootable_external_drives(run=_run_lsblk) -> list:
    """The USB and removable drives plugged in now that boot, or may.

    :return: a list of {"device": "/dev/sdb", "model": str, "size": str, "certain": bool, "reasons": [str]}.
      "certain" is True for an EFI system partition or a partition marked bootable, False when it only may boot (an
      ISO 9660 image or a FAT file system without those). The drive the running system is on is left out. Empty when
      there is none, and also when it cannot be told (no lsblk, an error, no answer in 5 seconds). Never raises.
    """
    try:
        found = []
        for drive in json.loads(run())["blockdevices"]:
            if not _is_external(drive) or str(drive.get("size")) in ("0B", "0"):        # an empty card reader
                continue
            if any(mount in _SYSTEM_MOUNTS for node in _tree(drive) for mount in node.get("mountpoints") or []):
                continue
            certain, possible = _signs(drive)
            if certain or possible:
                found.append({"device": _printable(drive.get("path"), 80), "model": _printable(drive.get("model")),
                              "size": _printable(drive.get("size"), 12), "certain": bool(certain),
                              "reasons": certain or possible})
        return found
    except Exception:
        return []


def _names(drives: list, with_size: bool) -> str:
    parts = []
    for drive in drives:
        details = [d for d in (drive["model"], drive["size"] if with_size else "") if d]
        if with_size and not drive["certain"]:
            details.append("may be bootable")
        parts.append(f"{drive['device']} ({', '.join(details)})" if details else drive["device"])
    return "; ".join(parts)


def enrolment_warning(drives: list = None) -> "str | None":
    """What to say before sealing a PCR-bound TPM slot; None when no such drive is plugged in."""
    drives = bootable_external_drives() if drives is None else drives
    if not drives:
        return None
    return (f"Bootable drive plugged in: {_names(drives, with_size=True)}. A drive that is in while the computer "
            "starts can change the TPM's boot measurements (PCRs), and this slot opens only with the ones of the last "
            "start. If it was in then: stop here, unplug it, restart, and enrol after that.")


def refusal_hint(drives: list = None) -> "str | None":
    """One line to add to a TPM refusal of a PCR-bound slot; None when no such drive is plugged in."""
    drives = bootable_external_drives() if drives is None else drives
    if not drives:
        return None
    kind = "bootable" if any(d["certain"] for d in drives) else "possibly bootable"
    return (f"{kind} drive plugged in: {_names(drives, with_size=False)}; if it was in when the computer started, "
            "unplug it and restart")


if __name__ == "__main__":
    json.dump(bootable_external_drives(), sys.stdout, indent=2)
    sys.stdout.write("\n")
