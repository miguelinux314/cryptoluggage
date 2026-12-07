#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The bootable-drive detector (cryptoluggage/boot_media.py) and where its warnings show up. lsblk's answer is a
stand-in everywhere: what is plugged into this machine plays no part."""
import isolated_env  # noqa: F401  (keeps the tests off the real ~/.config/cryptoluggage)
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import cryptoluggage
from cryptoluggage import __main__ as cli
from cryptoluggage import boot_media, serve, tpm_keyslot

ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
LINUX = "0fc63daf-8483-4772-8e79-3d69d8477de4"


def node(path, kind="part", children=None, **fields):
    entry = {"path": path, "type": kind, "tran": None, "rm": False, "hotplug": False, "size": "14.9G", "model": None,
             "fstype": None, "pttype": None, "parttype": None, "partflags": None, "mountpoints": [None]}
    entry.update(fields)
    if children:
        entry["children"] = children
    return entry


def stick(path="/dev/sdb", children=(), **fields):
    return node(path, "disk", list(children), **{"tran": "usb", "rm": True, "model": "Ultra Fit", **fields})


def found(*drives):
    return boot_media.bootable_external_drives(run=lambda: json.dumps({"blockdevices": list(drives)}))


class TestWhichDrives(unittest.TestCase):
    def test_a_live_stick_written_as_an_image(self):
        live = stick(fstype="iso9660", pttype="dos",
                     children=[node("/dev/sdb1", fstype="iso9660", pttype="dos", parttype="0x0", partflags="0x80"),
                               node("/dev/sdb2", fstype="vfat", pttype="dos", parttype="0xef")])
        (drive,) = found(live)
        self.assertEqual((drive["device"], drive["model"], drive["size"], drive["certain"]),
                         ("/dev/sdb", "Ultra Fit", "14.9G", True))
        self.assertEqual(drive["reasons"], ["partition marked bootable", "EFI system partition"])

    def test_an_efi_system_partition_on_gpt_whatever_the_case(self):
        self.assertTrue(found(stick(children=[node("/dev/sdb1", pttype="gpt", parttype=ESP.upper())]))[0]["certain"])

    def test_the_bit_0x80_means_bootable_only_in_an_mbr_table(self):
        self.assertEqual(found(stick(children=[node("/dev/sdb1", pttype="gpt", parttype=LINUX, partflags="0x80")])), [])

    def test_a_fat_or_iso_drive_only_may_boot(self):
        for kind in ("vfat", "iso9660"):
            (drive,) = found(stick(fstype=kind))
            self.assertFalse(drive["certain"], kind)

    def test_what_is_left_out(self):
        esp = [node("/dev/x1", pttype="gpt", parttype=ESP)]
        internal = node("/dev/nvme0n1", "disk", esp, tran="nvme")
        data_only = stick(children=[node("/dev/sdb1", fstype="ext4", pttype="gpt", parttype=LINUX)])
        empty_reader = stick("/dev/sda", size="0B")
        running_system = stick(children=[node("/dev/sdc1", parttype=ESP, mountpoints=["/boot/efi"])])
        self.assertEqual(found(internal, data_only, empty_reader, running_system), [])

    def test_a_removable_disc_and_a_hotplugged_card_count(self):
        disc = node("/dev/sr0", "rom", rm=True, tran="sata", fstype="iso9660")
        card = node("/dev/mmcblk0", "disk", [node("/dev/mmcblk0p1", fstype="vfat")], tran="mmc", hotplug=True)
        self.assertEqual([d["device"] for d in found(disc, card)], ["/dev/sr0", "/dev/mmcblk0"])

    def test_what_a_drive_calls_itself_cannot_write_to_the_terminal(self):
        (drive,) = found(stick(model="Evil\x1b[2J\nstick" + "x" * 99, fstype="vfat"))
        self.assertTrue(drive["model"].isprintable())
        self.assertLessEqual(len(drive["model"]), 40)

    def test_never_raises(self):
        def fail(error):
            def run():
                raise error
            return run
        for run in (fail(FileNotFoundError()), fail(subprocess.TimeoutExpired("lsblk", 5)),
                    fail(subprocess.CalledProcessError(1, "lsblk")), lambda: "not json", lambda: "{}",
                    lambda: '{"blockdevices": [3]}'):
            self.assertEqual(boot_media.bootable_external_drives(run=run), [])

    def test_lsblk_is_given_a_time_limit_and_asked_for_no_serial_numbers(self):
        with unittest.mock.patch.object(boot_media.subprocess, "run") as run:
            run.return_value.stdout = '{"blockdevices": []}'
            self.assertEqual(boot_media.bootable_external_drives(), [])
        self.assertEqual(run.call_args.kwargs["timeout"], boot_media.LSBLK_TIMEOUT_SECONDS)
        self.assertNotIn("SERIAL", " ".join(run.call_args.args[0]))


class TestWarnings(unittest.TestCase):
    DRIVE = [{"device": "/dev/sdb", "model": "Ultra Fit", "size": "14.9G", "certain": True, "reasons": ["x"]}]

    def plugged(self, drives):
        return unittest.mock.patch.object(boot_media, "bootable_external_drives", return_value=drives)

    def test_texts(self):
        self.assertIsNone(boot_media.enrolment_warning([]))
        self.assertIsNone(boot_media.refusal_hint([]))
        self.assertIn("/dev/sdb (Ultra Fit, 14.9G)", boot_media.enrolment_warning(self.DRIVE))
        self.assertNotIn("\n", boot_media.refusal_hint(self.DRIVE))
        maybe = [dict(self.DRIVE[0], certain=False)]
        self.assertTrue(boot_media.refusal_hint(maybe).startswith("possibly bootable drive"))
        self.assertIn("may be bootable", boot_media.enrolment_warning(maybe))

    def test_only_a_pcr_bound_refusal_mentions_the_drive(self):
        reason = tpm_keyslot.Tpm2Factor._refusal_reason
        for pcr_bound, expected in ((True, True), (False, False)):
            with self.plugged(self.DRIVE), \
                    unittest.mock.patch.object(tpm_keyslot.protocol, "is_pcr_bound", return_value=pcr_bound), \
                    unittest.mock.patch.object(tpm_keyslot.protocol, "container_requires_auth", return_value=True):
                self.assertEqual("/dev/sdb" in reason({}, object()), expected)

        class TimedOut:
            last_failure = "timeout"
        with self.plugged(self.DRIVE):
            self.assertEqual(reason({}, TimedOut()), "the TPM operation timed out")

    def test_the_page_is_asked_for_bootusb_with_a_drive_in(self):
        server = serve.Server(None, None)
        server._luggage = object()
        for kind, usual in (("tpm-machine", "MACHINE"), ("tpm-os", "OS"), ("tpm-session", "REBOOT")):
            word = usual if kind == "tpm-session" else "BOOTUSB"
            with self.plugged(self.DRIVE):
                self.assertEqual(server.keys_warning(kind)["word"], word, kind)
                with self.assertRaises(serve.ServeError) as refused:      # the usual word is not enough
                    server.keys_add(kind, confirm=None if kind == "tpm-session" else usual)
                self.assertEqual(refused.exception.data["word"], word, kind)
            with self.plugged([]):
                self.assertEqual(server.keys_warning(kind)["word"], usual, kind)
                with self.assertRaises(serve.ServeError):                 # nor BOOTUSB without a drive
                    server.keys_add(kind, confirm="BOOTUSB")
        server._luggage = None
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "c.lug")
            for drives, wrong, word in ((self.DRIVE, "HARDWARE", "BOOTUSB"), ([], "BOOTUSB", "HARDWARE")):
                with self.plugged(drives):
                    with self.assertRaises(serve.ServeError) as refused:
                        server.luggage_create(path, "tpm-machine", confirm=wrong)
                    self.assertEqual(refused.exception.data["word"], word)
                    self.assertEqual(server.luggage_create_warning("tpm-machine")["word"], word)
            self.assertFalse(os.path.exists(path))
        with open(os.path.join(os.path.dirname(serve.__file__), "webui", "app.js"), encoding="utf-8") as handle:
            self.assertIn(f"const BOOT_DRIVE_WORD = '{boot_media.CONFIRM_WORD}';", handle.read())

    def test_the_page_is_warned_for_machine_and_os_only(self):
        server = serve.Server(None, None)
        with self.plugged(self.DRIVE):
            for kind, expected in (("tpm-machine", True), ("tpm-os", True), ("tpm-session", False),
                                   ("fido2-nopin", False)):
                self.assertEqual("/dev/sdb" in server.keys_warning(kind)["warning"], expected, kind)
            self.assertIn("/dev/sdb", server.luggage_create_warning("tpm-os")["warning"])
            self.assertNotIn("/dev/sdb", server.luggage_create_warning("fido2-pin")["warning"])
        with self.plugged([]):
            self.assertNotIn("drive", server.keys_warning("tpm-machine")["warning"])


class TestTheCommandLineWarns(unittest.TestCase):
    """Both places that ask before sealing, with the test suite's fake tpm2 tools; each is answered with the wrong word,
    so nothing is sealed or created."""

    def shown(self, drives, action):
        boxes, self.asked = [], []
        environment = {"CRYPTOLUGGAGE_TPM_BACKEND": "direct", "CRYPTOLUGGAGE_NO_TPM": "",
                       "CRYPTOLUGGAGE_TPMD_TOOLDIR": os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_tpm2")}
        with unittest.mock.patch.dict(os.environ, environment), \
                unittest.mock.patch.object(boot_media, "bootable_external_drives", return_value=drives), \
                unittest.mock.patch.object(cli, "_print_message_box", side_effect=lambda text, **kw: boxes.append(text)), \
                unittest.mock.patch.object(cli.prompt_toolkit, "prompt", return_value="no"), \
                unittest.mock.patch.object(cli, "_confirm_prompt", side_effect=lambda word: self.asked.append(word) or ""), \
                contextlib.redirect_stdout(io.StringIO()):
            action()
        return "\n".join(boxes)

    def test_key_add(self):
        with tempfile.TemporaryDirectory() as folder, \
                cryptoluggage.Luggage.create_new(os.path.join(folder, "a.lug"), "pw",
                                                 argon2_memory_cost_kib=8 * 1024) as luggage:
            for level in ("machine", "os", "session"):
                text = self.shown(TestWarnings.DRIVE, lambda: cli.Main(luggage=luggage).add_tpm(**{level: True}))
                self.assertIn("It stops working", text, level)
                self.assertEqual("/dev/sdb" in text, level != "session", level)
                self.assertEqual(self.asked, [{"machine": "BOOTUSB", "os": "BOOTUSB", "session": "REBOOT"}[level]])
            self.assertNotIn("drive", self.shown([], lambda: cli.Main(luggage=luggage).add_tpm(machine=True)))
            self.assertEqual(self.asked, ["MACHINE"])
            self.assertEqual(len(luggage.list_keyslots()), 1)

    def test_create_with_a_tpm_key_only(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "b.lug")

            def create():
                with self.assertRaises(SystemExit):
                    cli._create_hardware_only_luggage(path, "tpm", "machine", False)

            self.assertIn("/dev/sdb", self.shown(TestWarnings.DRIVE, create))
            self.assertEqual(self.asked, ["BOOTUSB"])
            self.shown([], create)
            self.assertEqual(self.asked, ["HARDWARE"])
            self.assertFalse(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()
