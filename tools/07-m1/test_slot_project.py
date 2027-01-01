# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from target.slot_project import compare, getter, project_module


class ProjectFieldsTests(unittest.TestCase):
    def test_firmware_word(self):
        image = bytearray(128)
        struct.pack_into("<Q", image, 24, 64)
        struct.pack_into("<7I", image, 64, 0xb0000048, 0xf941b108, 0xb9404109, 0xaa0003e8,
                         0xaa1f03e0, 0xb9000109, 0xd65f03c0)
        self.assertEqual(getter(image, 0, 24), 64)
        struct.pack_into("<I", image, 72, 0xb9403d09)
        self.assertEqual(getter(image, 0, 24), 60)
        for pos in (64, 68, 72, 76, 80, 84, 88):
            bad = image.copy()
            bad[pos] ^= 1
            self.assertRaises(ValueError, getter, bad, 0, 24)

    def test_wrong_volume(self):
        self.assertRaises(ValueError, project_module, b"")

    def test_all_three_must_match(self):
        fields = dict(smem_item=135, project_offset=4, pcb_offset=64)
        report = compare(fields, fields, fields)
        self.assertTrue(report["both_vendor_drivers_match"])
        self.assertFalse(report["cross_boot_value_verified"])
        for key, value in (("smem_item", 134), ("project_offset", 8), ("pcb_offset", 60)):
            wrong = dict(fields, **{key:value})
            for i in range(3):
                args = [fields]*3
                args[i] = wrong
                self.assertRaises(ValueError, compare, *args)
            self.assertRaises(ValueError, compare, wrong, wrong, wrong)
