import gzip
import struct
import unittest

from ram.package import archive
from ram.start import bootconfig, validate


class StartTests(unittest.TestCase):
    def test_outcome_and_order(self):
        lines = ["Linux version 6.1.174-gf870a38a2536 (build)", "Machine model: linux,dummy-virt",
                 "Run /init as init process", "VELOX07 pid1 root-ro tmpfs worker-ready",
                 "reboot: Power down"]
        log = "\n".join(lines)
        validate("first", log)
        self.assertRaises(ValueError, validate, "vendor", log)
        self.assertRaises(ValueError, validate, "missing", log)
        for wrong in (lines[::-1], lines[1:], lines + [lines[3]], lines + ["Kernel panic"],
                      lines + ["VELOX07 reject root"], lines + ["dummy_hcd"]):
            self.assertRaises(ValueError, validate, "first", "\n".join(wrong))

    def test_overlay_does_not_replace_stock_init(self):
        raw = gzip.decompress(archive(b"executable", overlay=True))
        self.assertEqual(raw.count(b"070701"), 2)
        self.assertTrue(raw[110:].startswith(b"velox-init\0"))
        self.assertIn(b"TRAILER!!!", raw)
        self.assertRaises(ValueError, archive, b"executable", b"fixture", overlay=True)

    def test_vendor_page_alignment_and_footer(self):
        vendor = bytearray(4 * 4096)
        struct.pack_into("<I", vendor, 24, 4096)
        struct.pack_into("<IIQIIII", vendor, 2096, 2128, 7, 0, 108, 1, 108, 4)
        vendor.extend(b"x=y\n")
        self.assertEqual(bootconfig(vendor), b"x=y\n" + struct.pack("<II", 4, sum(b"x=y\n")) +
                         b"#BOOTCONFIG\n")
        self.assertRaises(ValueError, bootconfig, vendor[:-1])

    def test_split_requires_unique_entry_and_config(self):
        log = ("Linux version 6.1.174-gf870a38a2536 (build)\nMachine model: linux,dummy-virt\n"
               "Load bootconfig: 232 bytes 18 nodes\nRun /velox-init as init process\n"
               "VELOX07 pid1 split bootconfig root-ro tmpfs worker-ready\nreboot: Power down")
        validate("stock-first", log)
        for bad in (log.replace("232", "0"), log.replace("/velox-init", "/init"),
                    log + "\nRun /init as init process"):
            self.assertRaises(ValueError, validate, "stock-last", bad)
