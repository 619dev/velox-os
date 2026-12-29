import struct
import unittest

from boot_reason import flag_writes, project_reason, review
from rehearse import record
from slot_tables import ordered_targets, targets


class BootReasonTests(unittest.TestCase):
    def test_zero_is_ambiguous(self):
        self.assertEqual(project_reason(0, None), 0)
        self.assertEqual(project_reason(0, 0), 0)
        for error in (1, 1 << 63, (1 << 64)-1):
            self.assertEqual(project_reason(error, None), 0)
            self.assertRaises(ValueError, project_reason, error, 2)
        for bad in (True, -1, 256, 1.0):
            self.assertRaises(ValueError, project_reason, 0, bad)
            self.assertRaises(ValueError, flag_writes, bad)
        self.assertRaises(ValueError, project_reason, 1 << 64, None)
        self.assertRaises(ValueError, review, bytes(0xa0000))

    def test_flag_sources(self):
        for value in range(256):
            self.assertEqual(project_reason(0, value), value)
            direct = flag_writes(value)
            self.assertEqual(direct, dict(fastboot=value == 2, recovery=value in (1, 34)))
            self.assertEqual(flag_writes(value, fastboot_match=True), direct)
            for match in (dict(recovery_match=True), dict(fastboot_match=True, fastboot_check=True)):
                self.assertEqual(flag_writes(value, **match), direct | {"recovery": True})
        self.assertRaises(ValueError, flag_writes, 1, True, True)
        self.assertRaises(ValueError, flag_writes, 1, fastboot_check=1)

    def test_switch_preserves_duplicate_positions(self):
        pe = bytearray(0x90000)
        struct.pack_into("<9I", pe, 0xed7c, 0x7100311f, 0x54001008, 0xf00003e9, 0x913aa129,
                         0x52800155, 0x1000008a, 0x7868792b, 0x8b0b094a, 0xd61f0140)
        entries = [3, 1, 2, 1, 9, 8, 4, 4, 4, 0, 7, 300, 301]
        struct.pack_into("<13H", pe, 0x8dea8, *entries)
        args = (pe, 0xed9c, 0xed7c, 0xed80, 0xed84, 13)
        expected = [0xeda0 + 4*i for i in entries]
        self.assertEqual(ordered_targets(*args), expected)
        self.assertEqual(targets(*args), set(expected))
        self.assertRaises(ValueError, ordered_targets, *args[:-1], 12)

    def test_record_preserves_uncertainty(self):
        report = record("slot-guard")["boot_reason"]
        self.assertEqual(report["dispatch_rvas"][:2], ["0xeda0", "0xefd4"])
        self.assertEqual(len(report["dispatch_rvas"]), 13)
        self.assertEqual(report["flag_writes"]["both_requests"], dict(fastboot=True, recovery=True))
        for key in ("physical_key_mapping_verified", "actual_reason_byte_verified",
                    "final_mode_verified", "independent_recovery_verified"):
            self.assertIs(report[key], False)
