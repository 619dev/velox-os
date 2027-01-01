# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from vendor_pmic import bounds, review


class PmicTests(unittest.TestCase):
    def test_distinct_units_and_overlaps(self):
        self.assertEqual(bounds([(1162, 24, 4), (1162, 26, 4), (1306, 32, 64)]),
                         dict(prefix_bytes=2, tail_bytes=4))
        for item in ((1162, -1, 1), (1162, 4096, 1), (1162, 0, 0),
                     (1162, 4095, 2), (False, 0, 1)):
            self.assertRaises(ValueError, bounds, [item])

    def test_reviewed_ranges(self):
        data = record("vendor-pmic")
        ranges = data["nonzero_storage_selector"]
        self.assertEqual(ranges, [[1162, 14, 12], [1306, 782, 64], [1162, 548, 10]])
        self.assertEqual(data["candidate_bounds"], bounds(ranges))
        self.assertEqual(data["candidate_bounds"]["tail_bytes"], 10)
        self.assertTrue(data["full_stable_reads_assumed"])
        self.assertFalse(data["failed_read_reaches_write"] or data["runtime_execution_verified"]
                         or data["all_writers_identified"])
        self.assertRaises(ValueError, review, bytes(0x43000))
