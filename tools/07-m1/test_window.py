# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest
from unittest.mock import Mock, patch

from extract import operations
from rehearse import record
from target.placement import bounds
from target.window import board_ranges, config_tree, interval, kernel_window


class Window(unittest.TestCase):
    base = 0xa8000000
    end = 0xb8000000
    entries = [("UEFI_RESV", (base-4096, base)), ("Kernel", (base, end)),
               ("DXE_Heap", (end, end+4096))]

    def test_touching_edges(self):
        self.assertEqual(kernel_window(self.entries, [(0, self.base), (self.end, 1 << 32)]),
                         (self.base, self.end))

    def test_one_byte_overlap_or_containment(self):
        for span in ((0, self.base+1), (self.end-1, self.end+1),
                     (self.base+1, self.end-1), (0, 1 << 32)):
            with self.subTest(span=span):
                with self.assertRaisesRegex(ValueError, "board reservation"):
                    kernel_window(self.entries, [span])
                with self.assertRaisesRegex(ValueError, "XBL region"):
                    kernel_window(self.entries + [("other", span)], [])

    def test_missing_duplicate_or_misaligned(self):
        for entries in ([], self.entries * 2, [("Kernel", (self.base+1, self.end))]):
            with self.assertRaises(ValueError):
                kernel_window(entries, [])

    def test_empty_or_overflow(self):
        for pair in ((0, 0), (-1, 1), (1, -1), ((1 << 64)-1, 2)):
            with self.assertRaises(ValueError):
                interval(*pair)

    def test_firmware_scope(self):
        with self.assertRaisesRegex(ValueError, "unreviewed XBL"):
            config_tree(bytes(237568))
        with self.assertRaisesRegex(ValueError, "unexpected firmware"):
            operations(b"", {}, firmware=("boot",))

    @patch("target.window.children", return_value=[1, 2, 3])
    def test_multiple_ranges_and_unresolved_nodes(self, _):
        tree = Mock()
        tree.cells.return_value = [0, 4096]
        tree.prop.side_effect = [b"", struct.pack(">4Q", 1 << 32, 2, 3, 4), None, bytes(16)]
        self.assertEqual(board_ranges(tree), ([(1 << 32, (1 << 32)+2), (3, 7)], 1, 1))
        tree.prop.side_effect = [b"", bytes(15)]
        with self.assertRaisesRegex(ValueError, "invalid reserved reg"):
            board_ranges(tree)

    def test_record_matches_image_and_placement(self):
        report, inputs, image = map(record, ("window", "placement", "image-v4"))
        self.assertEqual(int(report["kernel_base"], 16), self.base)
        self.assertEqual(report["window_bytes"], self.end-self.base)
        self.assertEqual(int(report["window_end_exclusive"], 16), self.end)
        for key in ("native_boot_verified", "physical_placement_verified",
                    "runtime_parameters_verified", "dynamic_reservations_verified"):
            self.assertIs(report[key], False)
        for name, field in (("ota", "original_arm64_memory_bytes"), ("velox", "arm64_memory_bytes")):
            layout = bounds(0, self.end-self.base, image[field], inputs["ramdisk_bytes"],
                            inputs["fixture_config_bytes"], inputs["packed_board_bytes"])
            self.assertEqual(report[name], dict(kernel_end_exclusive=hex(self.base+image[field]),
                             dtb_start=hex(self.base+layout["dtb_offset"]),
                             ramdisk_start=hex(self.base+layout["ramdisk_offset"]),
                             kernel_headroom_bytes=layout["kernel_headroom_bytes"]))
