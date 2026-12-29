# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from rehearse import record
from target.placement import DT_GAP, PAGE, bounds, compare, fallback


class Placement(unittest.TestCase):
    def test_exact_fit_and_one_byte_overlap(self):
        size = 3 * PAGE + DT_GAP
        fit = bounds(0, size, PAGE, PAGE, PAGE, DT_GAP)
        for key in ("kernel", "ramdisk", "dtb"):
            self.assertEqual(fit[key + "_headroom_bytes"], 0)
        for args in ((PAGE+1, PAGE, PAGE, DT_GAP), (PAGE, PAGE, PAGE+1, DT_GAP),
                     (PAGE, PAGE, PAGE, DT_GAP+1), (PAGE, PAGE+1, PAGE, DT_GAP)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                bounds(0, size, *args)

    def test_no_unsigned_wrap(self):
        for size, ram in ((1, PAGE), (1 << 64, PAGE), (1 << 34, (1 << 32)-PAGE)):
            with self.subTest(size=size), self.assertRaises(ValueError):
                bounds(0, size, PAGE, ram, 1, 1)

    def test_unknown_abl(self):
        with self.assertRaisesRegex(ValueError, "ABL mismatch"):
            fallback(bytes(278528))

    @patch("target.placement.fallback", return_value=(0x80000, 0x5600000))
    def test_record_and_dynamic_threshold(self, _):
        image = record("image-v4")
        report = record("placement")
        stock, target = image["original_arm64_memory_bytes"], image["arm64_memory_bytes"]
        inputs = (report["ramdisk_bytes"], report["fixture_config_bytes"], report["packed_board_bytes"])
        self.assertEqual(compare(b"", stock, target, *inputs), report)
        size = report["velox"]["minimum_dynamic_window_bytes"]
        self.assertEqual(bounds(0, size, target, *inputs)["kernel_headroom_bytes"], 0)
        self.assertEqual(bounds(0, size, stock, *inputs)["kernel_headroom_bytes"],
                         image["additional_memory_vs_ota"])
        with self.assertRaisesRegex(ValueError, "overlaps"):
            bounds(0, size-1, target, *inputs)
