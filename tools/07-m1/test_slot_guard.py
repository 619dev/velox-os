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
        self.assertRaises(ValueError, slot_evidence, bytes(100), record("fastboot"),
                          record("boot-path"), record("boot-storage"))


class ActiveScanTests(unittest.TestCase):
    def test_all_byte_pairs(self):
        from slot_scan import scan
        # Independent truth table: active flag plus positive priority, A wins ties.
        for a in range(256):
            for b in range(256):
                left, right = a % 8, b % 8
                if left >= 5 and left >= right:
                    expected = "a"
                elif right >= 5:
                    expected = "b"
                elif a in range(0, 64, 8):
                    expected = "initialize-a"
                else:
                    expected = "no-candidate"
                self.assertEqual(scan(a, b), expected, (a, b))

    def test_no_candidate_is_not_an_automatic_fallback(self):
        from slot_scan import scan
        for a in (1, 4, 64, 128, 192):
            self.assertEqual(scan(a, 0), "no-candidate")
        self.assertEqual(scan(0x38, 0), "initialize-a")
        self.assertEqual(scan(0x38, 5), "b")
        for bad in (True, -1, 256, 1.0):
            self.assertRaises(ValueError, scan, bad, 0)
            self.assertRaises(ValueError, scan, 0, bad)

    def test_observed_flags(self):
        from slot_scan import observed_scan
        fast = record("fastboot")
        result = observed_scan(fast)
        self.assertEqual(result, record("slot-guard")["active_scan"])
        self.assertEqual(result["synthetic_pairs"], 64**2)
        self.assertEqual(result["matching_current_slot"], 1152)
        self.assertEqual(result["outcomes"]["initialize-a"], 0)
        self.assertFalse(result["unchanged_table_since_query_verified"])
        for key in ("slot-unbootable:a", "slot-successful:a"):
            fast[key] = "no"
            self.assertEqual(observed_scan(fast)["outcomes"]["initialize-a"],
                             0 if key == "slot-unbootable:a" else 320)
        for key in ("slot-unbootable:a", "slot-successful:a", "slot-unbootable:b", "slot-successful:b"):
            self.assertRaises(ValueError, observed_scan, {**fast, key: None})
        self.assertRaises(ValueError, observed_scan, {**fast, "current-slot": "a"})
