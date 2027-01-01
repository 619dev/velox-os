# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import unittest

from controller.ramdisk_scope import entries
from ram.package import archive
from target.recovery_order import combine, rename, verify


class RecoveryOrderTests(unittest.TestCase):
    def setUp(self):
        self.stock = gzip.decompress(archive(b"stock-init\0", generic=True))

    def test_preserve_archive(self):
        merged = combine(self.stock, b"router", panel=b"\x7fELFpanel", firmware={"iris7.fw": b"fw"})
        files = dict(entries(merged))
        self.assertEqual(files[b"orig"], b"stock-init\0")
        self.assertEqual(files[b"init"], b"router")
        self.assertEqual(files[b"panel.ko"], b"\x7fELFpanel")
        self.assertEqual(files[b"lib/firmware/iris7.fw"], b"fw")
        self.assertEqual(len(files), len(dict(entries(self.stock)))+5)
        self.assertRaises(ValueError, combine, merged, b"second")

    def test_rename_only_a_member(self):
        for old, new in ((b"init", b"toolong"), (b"absent", b"unused"), (b"dev", b"sys")):
            self.assertRaises(ValueError, rename, self.stock, old, new)
        renamed = rename(self.stock, b"init", b"orig")
        self.assertEqual(rename(renamed, b"orig", b"init"), self.stock)

    def test_routed_needs_stock_execution(self):
        routed = ("Run /init as init process\nVXRECOVERY stock first stage requested\n"
                  "init: init first stage started!\ninit: Loading module /lib/modules/example.ko\n"
                  "reboot: Restarting system with command 'recovery'\n")
        self.assertIn("stock first stage", verify(routed, "routed"))
        self.assertRaises(ValueError, verify, routed, "stock")
        for bad in ("Kernel panic", "Initramfs unpacking failed", "VELOX07", "rdinit=other"):
            self.assertRaises(ValueError, verify, routed+bad, "routed")
        for line in routed.splitlines():
            self.assertRaises(ValueError, verify, routed.replace(line, ""), "routed")

    def test_incomplete(self):
        text = "Run /init as init process\nVXRECOVERY rejected\nreboot: Power down\n"
        verify(text, "incomplete")
        self.assertRaises(ValueError, verify, text+"init: init first stage started!", "incomplete")
