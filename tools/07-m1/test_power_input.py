import unittest

from rehearse import record
from target.fastboot_menu import SELECT
from target.power_input import first_confirm, review, scan


class PowerInputTests(unittest.TestCase):
    def test_clock_starts_at_first_nonzero_sample(self):
        for start in (0, 1000, 2**64-252):
            first = [(0, False, False), (start, True, False)]
            self.assertIsNone(first_confirm(first + [(start+250, True, False)]))
            self.assertEqual(first_confirm(first + [(start+250, True, False), (start+251, True, False)]),
                             start+251)

    def test_only_first_confirmation_counts(self):
        self.assertIsNone(first_confirm([]))
        self.assertIsNone(first_confirm([(0, False, False), (300, False, False)]))
        self.assertEqual(first_confirm([(0, True, False), (50, False, False), (100, True, False), (150, False, False)]), 50)
        self.assertEqual(first_confirm([(0, True, False), (0, False, False)]), 0)

    def test_unknown_samples_not_treated_as_release(self):
        for bad in (None, 0, 1, SELECT, "pressed"):
            self.assertRaises(ValueError, first_confirm, [(0, True, False), (1, bad, False)])
        for bad in (-1, True, 0.5, 2**64, 8):
            self.assertRaises(ValueError, first_confirm, [(9, True, False), (bad, False, False)])
        self.assertRaises(ValueError, review, b"", b"", b"")

    def test_simultaneous_sample_does_not_select(self):
        self.assertEqual(scan(True, True), 8)
        self.assertEqual(scan(False, True), 2)
        both = [(0, True, True)]
        end = [(100, False, False)]
        self.assertIsNone(first_confirm(both + end))
        self.assertIsNone(first_confirm(both + [(50, False, True)] + end))
        self.assertEqual(first_confirm(both + [(50, True, False)] + end), 100)
        self.assertRaises(ValueError, scan, True, None)

    def test_static_report_is_not_a_device_trace(self):
        check = record("window")["power_input"]
        self.assertEqual(check["platform_key_map"], [1, 2, 3, 0, 0])
        self.assertEqual(check["power_index"], 0)
        self.assertEqual(check["power_only_scan"], SELECT)
        self.assertTrue(check["reset_after_read"])
        self.assertEqual(check["synthetic_after_both"], dict(both_up=None, power_only=100, down_only=None))
        self.assertEqual((check["down_index"], check["down_scan"], check["simultaneous_scan"]), (2, 2, 8))
        self.assertEqual(check["synthetic_confirm_at"], dict(idle=None, next_not_ready=50, held=300))
        for key in ("live_console_verified", "observed_exit_explained", "independent_recovery_verified"):
            self.assertIs(check[key], False, False)
