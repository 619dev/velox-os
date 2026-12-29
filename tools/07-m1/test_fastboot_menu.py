import unittest

from rehearse import record
from target.fastboot_menu import SELECT, THRESHOLD, advance, confirm, review


class FastbootMenuTests(unittest.TestCase):
    def test_first_sample_and_changes(self):
        for elapsed in (0, 1, 250, 251, 2**64-1):
            self.assertFalse(confirm(0, SELECT, elapsed))
            for other in (1, 2, 0xffff):
                self.assertFalse(confirm(SELECT, other, elapsed))
                self.assertFalse(confirm(other, SELECT, elapsed))
                self.assertFalse(confirm(other, 0, elapsed))

    def test_zero_dispatches_previous_scan(self):
        self.assertTrue(confirm(SELECT, 0, 0))
        self.assertFalse(confirm(0, 0, 999))
        self.assertFalse(confirm(SELECT, SELECT, 250))
        self.assertTrue(confirm(SELECT, SELECT, 251))

    def test_invalid_samples_and_unreviewed_image(self):
        for bad in (None, -1, True, 65536, 1.0):
            self.assertRaises(ValueError, confirm, bad, 0, 0)
            self.assertRaises(ValueError, confirm, SELECT, bad, 0)
        for bad in (None, -1, True, 2**64):
            self.assertRaises(ValueError, confirm, SELECT, SELECT, bad)
        self.assertRaises(ValueError, review, bytes(128))

    def test_volume_down_moves_without_confirming(self):
        for count in (4, 5):
            self.assertEqual([advance(i, count) for i in range(count)], list(range(1, count))+[0])
        for index, count in ((-1, 4), (4, 4), (0, 3), (0, 6), (True, 5)):
            self.assertRaises(ValueError, advance, index, count)
        menu = record("window")["fastboot_menu"]
        self.assertEqual(menu["after_one_down"], "Restart bootloader")
        self.assertIs(menu["down_confirms"], False)

    def test_static_report(self):
        menu = record("window")["fastboot_menu"]
        self.assertEqual((menu["initial_item"], menu["initial_timeout"]), ("START", 0))
        self.assertEqual((menu["confirm_scan"], menu["threshold"]), (SELECT, THRESHOLD))
        self.assertEqual(menu["start_reset_argument"], 0x3e)
        self.assertEqual(menu["synthetic_confirmation"],
                         dict(first=False, next_zero=True, unchanged_at_threshold=False,
                              unchanged_above_threshold=True))
        for key in ("physical_scan_verified", "observed_exit_explained", "independent_recovery_verified"):
            self.assertIs(menu[key], False)
