import unittest

from rehearse import record
from slot_sequence import ACTIVE, review, sequence


class SequenceTests(unittest.TestCase):
    def setUp(self):
        self.base = {k: v << 48 for k, v in record("installed-firmware")["gpt"]["attribute_bytes"].items()}
        self.luns = record("boot-storage")["scsi_luns"] | {"uefi_b": 4}
        self.work = self.base | {"xbl_a": self.base["xbl_a"] ^ ACTIVE}

    def test_transient_drift_writes_twice_per_copy(self):
        result = sequence(self.luns, self.base, self.work)
        for stage in ("clear", "active"):
            self.assertEqual(result[stage]["write_calls"], [[1, "primary"], [1, "backup"]])
        self.assertEqual(result["changed_copies"], [])
        self.assertNotEqual(self.base["xbl_a"], self.work["xbl_a"])

    def test_first_failure_changes_second_pass(self):
        result = sequence(self.luns, self.base, self.work, clear_fail=(1, "backup"))
        self.assertEqual(result["active"]["write_calls"], [[1, "primary"]])
        self.assertEqual(result["changed_copies"], [])

    def test_second_failure_can_leave_split_media(self):
        result = sequence(self.luns, self.base, self.work, active_fail=(1, "backup"))
        self.assertTrue(result["active"]["reference_matches"])
        self.assertFalse(result["copies_equal"])
        self.assertEqual(result["changed_copies"], ["backup"])

    def test_reject_changed_selection_or_unreached_error(self):
        for name in ("boot_a", "boot_b"):
            with self.assertRaisesRegex(ValueError, "successful B"):
                sequence(self.luns, self.base, self.base | {name: self.base[name] ^ ACTIVE})
        with self.assertRaisesRegex(ValueError, "not reached"):
            sequence(self.luns, self.base, self.base, clear_fail=(4, "primary"))

    def test_record_and_retry_control(self):
        report = review()
        self.assertEqual(report, record("slot-sequence"))
        self.assertEqual(report["successful_round_trips"], 143)
        self.assertEqual(report["injected_write_errors"], 572)
        control = report["retry_counter_control"]
        self.assertEqual(control["changed_copies"], ["primary", "backup"])
        self.assertEqual(control["active"]["write_calls"], [])
        self.assertFalse(report["persistent_write_ruled_out"])
