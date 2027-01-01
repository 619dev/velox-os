# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from rehearse import record
from temporary_risk import review
from vendor_faults import simulate


class VendorFaultTests(unittest.TestCase):
    def test_stable_absent_or_ambiguous(self):
        for count in (0, 2):
            result = simulate(4096, count, count, 0)
            self.assertFalse(result["read_callback"] or result["write_callback"])
            self.assertIsNone(result["changed_if_write_succeeds"])

    def test_second_lookup_can_change(self):
        for count in (0, 2):
            result = simulate(4096, count, 1, 0)
            self.assertFalse(result["read_callback"])
            self.assertTrue(result["write_callback"])
            self.assertEqual(result["changed_if_write_succeeds"], 4070)
            self.assertIsNone(simulate(4096, 1, count, 4096)["changed_if_write_succeeds"])

    def test_callback_does_not_imply_complete_read(self):
        cases = record("vendor-io")["paired_io"]["synthetic_matching_prefix"]
        for size in (512, 4096):
            for supplied in (0, 1, 25, 26, 27, size//2, size-1, size):
                result = simulate(size, 1, 1, supplied)
                self.assertTrue(result["read_callback"] and result["write_callback"])
                self.assertEqual(result["changed_if_write_succeeds"], size-max(26, supplied))
            self.assertEqual(cases[str(size)], dict(cases=15, write_calls=5, full_read=0,
                                                   no_read_then_write=2, half_read=size//2,
                                                   no_data=size-26))

    def test_reject_impossible_input(self):
        for args in ((8192, 1, 1, 0), (512, 0, 1, 1), (512, 2, 1, 512), (512, 1, 1, 513),
                     (512, 1, 1, -1), (512, True, 1, 0), (512, 1, 3, 0), (512, 1, 1, False)):
            self.assertRaises(ValueError, simulate, *args)

    def test_review_cannot_treat_normal_return_as_write_status(self):
        report = review()
        self.assertIs(report["vendor_write_without_read_callback_possible"], True)
        self.assertIs(report["vendor_write_status_returned"], False)
        vendor = record("vendor-io")
        vendor["paired_io"]["write_status_returned"] = True
        with patch("temporary_risk.record", side_effect=lambda key:
                   vendor if key == "vendor-io" else record(key)):
            self.assertRaises(ValueError, review)
