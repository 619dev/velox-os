# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from rehearse import record
from target.init_boot import padded_ramdisk, split_enabled


def header(size, version=4):
    page = bytearray(4096)
    struct.pack_into("<8s9I", page, 0, b"ANDROID!", 0, size, 0, 1584, 0, 0, 0, 0, version)
    return bytes(page)


class SplitRamdisk(unittest.TestCase):
    def test_version_and_size_gates(self):
        valid = header(1)
        for boot, init in ((header(0, 3), valid), (header(0), header(1, 3)),
                           (header(0), header(0)), (valid[:43], valid), (valid, valid[:43])):
            self.assertFalse(split_enabled(boot, init))

    def test_copy_boundary_is_independent_of_vendor_length(self):
        for size in (1, 4095, 4096, 4097):
            body = b"x" * size
            tail = bytes(-size % 4096)
            init = header(size) + body + tail + b"outside"
            out, report = padded_ramdisk(header(0), init, b"vendor" + body, b"cfg")
            self.assertEqual(out, b"vendor" + body + tail)
            self.assertEqual(report["copy_bytes"], size + len(tail))
            self.assertEqual(report["headroom_bytes"], 8192 - 6 - 3)

    def test_reject_short_or_different_inputs(self):
        init = header(1) + b"x" + bytes(4095)
        for raw in (init[:-1], init[:-1] + b"y", header(9999), init[:20] + bytes(4) + init[24:]):
            with self.assertRaises(ValueError):
                padded_ramdisk(header(0), raw, b"vendorx", b"cfg")
        with self.assertRaises(ValueError):
            padded_ramdisk(header(0), init, b"vendory", b"cfg")
        with self.assertRaises(ValueError):
            padded_ramdisk(header(0), init, b"vendorx", bytes(8192))

    def test_aligned_boot_matches_reference_placement(self):
        report = record("aligned-init")
        plain = record("direct")["board"]
        case = report["direct"]
        for key in ("kernel", "dtb", "initrd", "poweroff"):
            self.assertEqual(case[key], plain[key])
        self.assertTrue(case["worker_ready"] and case["shutdown"])
        self.assertFalse(case["native_boot_verified"] or report["physical_copy_verified"])
        self.assertEqual(int(case["initrd_end"], 16) - int(plain["initrd_end"], 16), 653)
        self.assertEqual(report["headroom_bytes"], 4803)
