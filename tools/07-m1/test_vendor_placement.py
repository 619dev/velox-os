# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from rehearse import record
from vendor_placement import evidence, matches_prefix, placement, prefixes, review_paths


class PlacementTests(unittest.TestCase):
    def test_bounded_prefix_comparison(self):
        table = (8).to_bytes(8, "little") + "abl\0".encode("utf-16le")
        names = prefixes(table, 0, 1)
        self.assertEqual(names, ("abl",))
        for name in ("abl", "abl_b"):
            self.assertTrue(matches_prefix(name, names))
        for name in ("ab", "ABL", "xabl", "oplusreserve1"):
            self.assertFalse(matches_prefix(name, names))

    def test_invalid_prefix_table(self):
        for table in (bytes(7), bytes(8), (9).to_bytes(8, "little")+bytes(8),
                      (16).to_bytes(8, "little"), (8).to_bytes(8, "little")+b"a\0"*36):
            self.assertRaises(ValueError, prefixes, table, 0, 1)

    def test_only_candidate_range(self):
        for media in (512, 4096):
            capacity = 1163*media
            self.assertEqual(placement(media, media, 1162, capacity), 1162*media)
            for skip in (0, 1161, 1163, 2**32, True):
                self.assertRaises(ValueError, placement, media, media, skip, capacity*2)
            for length in (capacity-1, capacity-media, capacity+1):
                self.assertRaises(ValueError, placement, media, media, 1162, length)
            for chunk in (0, media-1, media+1, 2**32):
                self.assertRaises(ValueError, placement, media, chunk, 1162, capacity)
        # Correct starting position but twice the saved length.
        self.assertRaises(ValueError, placement, 512, 1024, 581, 1048576)
        self.assertRaises(ValueError, placement, 8192, 8192, 1162, 16777216)

    def test_no_claim_of_live_restore(self):
        data = record("vendor-placement")
        self.assertEqual(data["conditional_prefix_checks"], {
            "critical": {"entries": 24, "candidate_matches": False},
            "state_specific": {"entries": 3, "candidate_matches": False}})
        self.assertIs(data["independent_lock_check"], True)
        self.assertEqual(data["ordinary_first_block"], 0)
        self.assertEqual(data["modeled_sparse_byte_offsets"], {"512": 594944, "4096": 4759552})
        for key in ("device_restore_verified", "other_writes_excluded",
                    "partition_accepted_verified", "skip_reaches_block_writer"):
            self.assertIs(data[key], False)

    def test_unreviewed_input_or_wrong_handler(self):
        self.assertRaises(ValueError, evidence, bytes(278528))
        with patch("vendor_placement.registration", return_value=[(b"flash:", 0x1234)]):
            self.assertRaises(ValueError, review_paths, b"")
