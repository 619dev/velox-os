# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from recovery_modes import requests
import bcb_lab as lab


class GuestTests(unittest.TestCase):
    def test_require_evidence(self):
        log = ("started service 'recovery' has pid 42\nVXBCB state=1\nVXBCB marker=boot_once\n"
               "VXBCB marker=ui\nVXBCB marker=drm_missing\nVXBCB done\n")
        self.assertTrue(lab.classify(log, "once")["boot_once_logged"])
        empty = log.replace("state=1", "state=0").replace("VXBCB marker=boot_once\n", "")
        self.assertFalse(lab.classify(empty, "empty")["boot_once_logged"])
        for fault in ("state=2", "marker=wipe", "marker=sideload", "marker=fastboot", "marker=rescue"):
            with self.assertRaises(ValueError):
                lab.classify(log.replace("done", fault+"\nVXBCB done"), "once")
        for missing in ("boot_once", "done", "drm_missing", "state=1"):
            with self.assertRaises(ValueError):
                lab.classify(log.replace(missing, ""), "once")

    def test_prefix_scope(self):
        def check(cmd, enabled=False, reason=0):
            return requests(cmd.ljust(32, b"\0"), reason, enabled)

        self.assertTrue(check(b"boot-recovery")["recovery"])
        self.assertFalse(check(b"boot-fastboot")["recovery"])
        self.assertTrue(check(b"boot-fastboot", True)["recovery"])
        for enabled in (True, False):
            self.assertFalse(any(check(lab.MODES["once"], enabled).values()))
            self.assertTrue(check(lab.MODES["once"], enabled, 2)["fastboot"])
        with self.assertRaises(ValueError):
            requests(b"", 0, False)

    def test_virtual_archive(self):
        rc = lab.member(4, lab.RC, 0o644, b"# fixture\non boot\n")
        program = lab.member(5, b"system/bin/recovery", 0o755, lab.RC+b"\0")
        trailer = lab.member(6, b"TRAILER!!!", 0, b"")
        original = program + rc + lab.member(7, b"prop.default", 0o644, b"ro.minui.pixel_format=RGBX_8888") + trailer
        for vkms in (None, b"display"):
            files = dict(lab.entries(lab.fixture(original, "once", b"observer", vkms)))
            self.assertEqual(files[b"system/bin/recovery"], lab.RC+b"\0")
            self.assertEqual(files[b"vx-misc"], b"bootonce-bootloader".ljust(1 << 20, b"\0"))
            self.assertEqual(b"velox-init" in files, bool(vkms))
            self.assertEqual(b"insmod /vx-vkms.ko" in files[lab.RC], bool(vkms))
        with self.assertRaises(ValueError):
            lab.fixture(rc + original, "once", b"observer")

    def test_display_requires_clear_after_enable(self):
        log = ("Run /velox-init as init process\n[drm] Initialized vkms 1.0.0\n"
               "started service 'recovery' has pid 42\nVXBCB state=1\nVXBCB marker=boot_once\n"
               "VXBCB marker=ui\nVXBCB marker=enabled\nVXBCB marker=starting\n"
               "VXBCB marker=command\nVXBCB state=0\nVXBCB done\n")
        report = lab.classify(log, "once", True)
        self.assertTrue(report["message_cleared"])
        self.assertFalse(report["menu_verified"])
        for bad in ("marker=set_failed", "marker=wipe", "state=2", "state=0", "marker=sideload"):
            with self.assertRaises(ValueError):
                lab.classify(log.replace("done", bad+"\nVXBCB done"), "once", True)
        for missing in ("state=0", "marker=enabled", "marker=boot_once"):
            with self.assertRaises(ValueError):
                lab.classify(log.replace(missing, ""), "once", True)
