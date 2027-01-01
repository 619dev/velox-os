# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from controller.ramdisk_scope import entries
from modified_init import decode
from ram.package import archive
from target.stock_panel import build, check_iris, validate


class StockPanelTests(unittest.TestCase):
    def test_ramdisk(self):
        panel = b"\x7fELFpanel"
        firmware = {"iris7.fw": b"test"}
        image, ram, sizes = build(b"init", panel, 0, firmware)
        self.assertEqual(len(image), 8 << 20)
        self.assertEqual(sizes["free_bytes"], (8 << 20)-8192)
        files = dict(entries(decode(ram)[1]))
        self.assertEqual(files[b"init"], b"init")
        self.assertEqual(files[b"lib/firmware/iris7.fw"], b"test")
        self.assertEqual(files[b"panel.ko"], panel)
        self.assertNotIn(b"velox-init", files)
        for bad in ("../init.fw", "x/y.fw", "x.ko", "iris\0.fw"):
            self.assertRaises(ValueError, build, b"init", panel, 0, {bad:b"test"})
        self.assertRaises(ValueError, archive, b"init", lab_panel=panel)
        self.assertRaises(ValueError, archive, b"init", generic=True, iris=firmware)

    def test_guest_rejection(self):
        start = "Run /init as init process"
        stop = "reboot: Power down"
        reject = [start, "VXIRIS rejected", "VXPANEL rejected", stop]
        check_iris("\n".join(reject), damaged=True)
        load = "VXPANEL load /panel.ko 0"
        for lines in (reject+[load], reject+["BUG:"], reject[1:], reject+[stop], reject+reject):
            self.assertRaises(ValueError, check_iris, "\n".join(lines), damaged=True)
        ok = [start, "VXIRIS checked 6", load, stop]
        check_iris("\n".join(ok), damaged=False)
        self.assertRaises(ValueError, check_iris, "\n".join([start,load,ok[1],stop]), damaged=False)

    def test_kernel_and_default_entry(self):
        log = "\n".join(("Linux version 6.1.174-gf870a38a2536 test", "Machine model: linux,dummy-virt",
                          "Load bootconfig: 232 bytes", "Run /init as init process", "VXIRIS checked 6",
                          "VXPANEL invalid selection", "VXPANEL rejected", "reboot: Power down"))
        self.assertEqual(validate(log, [], "duplicate", stock=True)["loaded"], 0)
        self.assertRaises(ValueError, validate, log, [], "duplicate")
        self.assertRaises(ValueError, validate, log.replace("Run /init", "Run /velox-init"),
                          [], "duplicate", stock=True)
