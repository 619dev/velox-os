import unittest

from boot_selection import TABLE_BYTES, ENTRY_BYTES, comparison_exit, slot_evidence
from rehearse import record


class SlotGuardTests(unittest.TestCase):
    def test_synthetic_snapshots(self):
        for index in (0, 1, TABLE_BYTES // ENTRY_BYTES - 1):
            reference = bytes(TABLE_BYTES)
            table = bytearray(reference)
            self.assertTrue(comparison_exit(table, reference, index))
            flag = index * ENTRY_BYTES + 54
            table[flag] = 128
            self.assertTrue(comparison_exit(table, reference, index))
            self.assertFalse(comparison_exit(table, bytes(table), index))
            self.assertEqual(table[flag], 128)
            table[flag] = 0
            for other in (0, flag - 1, flag, flag + 1, TABLE_BYTES - 1):
                table[other] = 1
                self.assertFalse(comparison_exit(table, reference, index))
                table[other] = 0

    def test_invalid_table(self):
        table = bytes(TABLE_BYTES)
        for index in (-1, True, 256):
            self.assertRaises(ValueError, comparison_exit, table, table, index)
        self.assertRaises(ValueError, comparison_exit, table, table[:-1], 1)

    def test_slot_flags_do_not_authorize(self):
        data = record("slot-guard")
        self.assertTrue(data["equal_tables_skip_this_update"])
        self.assertFalse(data["active_flag_alone_proves_equality"])
        self.assertFalse(data["persistent_write_ruled_out"])
        self.assertFalse(data["temporary_boot_verified"])
        self.assertRaises(ValueError, slot_evidence, bytes(100), record("fastboot"), record("boot-path"))
