# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from rehearse import record
from slot_origin import evidence, local, scan_enabled


class OriginTests(unittest.TestCase):
    def test_local_call_and_tail_branch(self):
        # BL helper, B return, helper, RET
        pe = bytes(4096) + struct.pack("<4I", 0x94000002, 0x14000002, 0xd65f03c0, 0xd65f03c0)
        self.assertEqual(local(pe, 4096, 4112, {}, {}), {4096, 4100, 4108})
        self.assertEqual(local(pe, 4096, 4112, {}, {}, {4100}), {4096, 4100})

    def test_no_invented_returns(self):
        pe = bytes(4096) + struct.pack("<2I", 0x9400011f, 0xd65f03c0)
        self.assertEqual(local(pe, 4096, 4104, {}, {}), {4096})  # stack failure
        for op in (0xd61f0100, 0x14000002):
            self.assertRaises(ValueError, local, bytes(4096)+struct.pack("<I", op), 4096, 4100, {}, {})
        self.assertRaises(ValueError, evidence, bytes(278528))

    def test_suffix_count_is_not_uniqueness(self):
        self.assertFalse(scan_enabled([]))
        self.assertFalse(scan_enabled(["boot", "boot_b", "init_boot_a", "boot_c"]))
        self.assertTrue(scan_enabled(["boot_b", "boot_a"]))
        self.assertTrue(scan_enabled(["boot_a", "boot_a"]))
        self.assertTrue(scan_enabled(["boot_a", "boot_b_extra"]))

    def test_reviewed_entry(self):
        data = record("slot-origin")
        self.assertTrue(data["snapshot_call_before_return"])
        self.assertGreater(data["error_arm_unresolved_sites"], 0)
        for key in ("runtime_path_verified", "persistent_write_ruled_out",
                    "native_boot_verified", "copy_success_verified"):
            self.assertFalse(data[key])
        paths = data["paths"]
        self.assertTrue(paths["lookup_nonerror"]["fastboot"])
        self.assertFalse(paths["lookup_nonerror"]["fastboot_without_enumeration"])
        self.assertTrue(paths["lookup_error_helper_zero"]["fastboot_without_enumeration"])
        self.assertFalse(paths["lookup_error_helper_nonzero"]["fastboot"])
