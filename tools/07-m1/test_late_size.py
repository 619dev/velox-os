# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from rehearse import record
from target import late_size


class LateSize(unittest.TestCase):
    def test_static_path(self):
        pe = bytearray(0xa0000)
        for pc, value in ((0x7458, 0xd0000499), (0xa26c, 0x910a8339),
                          (0x747c, 0xd0000420), (0x7480, 0x912e0800),
                          (0x8cc0, 0xb0000481), (0x8cc4, 0xb0000420),
                          (0x8cc8, 0x912e0800), (0x8d0c, 0x90000421), (0x8d10, 0x91296821)):
            struct.pack_into("<I", pe, pc, value)
        for pc, raw in ((0x8dB82, "KernelSize\0".encode("utf-16le")),
                        (0x8ca5a, b"Failed to get size of kernel region\n\0")):
            pe[pc:pc+len(raw)] = raw
        for pc, ops in late_size.SITES.items():
            struct.pack_into(f"<{len(ops)}I", pe, pc, *ops)
        late_size.review(pe)
        for offset in [0x8db82, 0x8ca5a, 0x8cc0, 0x8cc8] + list(late_size.SITES):
            pe[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                late_size.review(pe)
            pe[offset] ^= 1

    def test_geometry_does_not_imply_dispatch(self):
        report = record("dispatch")
        paths = report["late_size"]
        for key in ("dynamic_size_missing", "fallback_size_missing"):
            self.assertEqual(paths[key], {"return_before_exit_services": True})
        self.assertEqual(paths["fallback_size_available"]["beyond_placement_bytes"],
                         (256-86)*1048576+524288)
        self.assertEqual(paths["dynamic"]["beyond_placement_bytes"], 0)
        self.assertEqual(paths["dynamic"]["runtime_not_covered_bytes"], 0)
        self.assertFalse(paths["late_read_observed"] or paths["exit_services_observed"]
                         or paths["cache_effects_verified"])

    def test_short_and_invalid_sizes(self):
        self.assertEqual(late_size.span(8, 64, 31, 32)["runtime_not_covered_bytes"], 1)
        for args in ((8, 64, 0, 1), (8, 64, 1, 57), (8, 64, (1 << 64)-8, 1),
                     (-1, 64, None, 1), (8, 8, None, 1)):
            self.assertRaises(ValueError, late_size.span, *args)
