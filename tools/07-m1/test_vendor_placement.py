# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from rehearse import record
from vendor_placement import evidence, placement, review_paths


class PlacementTests(unittest.TestCase):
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
        self.assertEqual(data["ordinary_first_block"], 0)
        self.assertEqual(data["modeled_sparse_byte_offsets"], {"512": 594944, "4096": 4759552})
        for key in ("device_restore_verified", "other_writes_excluded",
                    "partition_accepted_verified", "skip_reaches_block_writer"):
            self.assertIs(data[key], False)

    def test_unreviewed_input_or_wrong_handler(self):
        self.assertRaises(ValueError, evidence, bytes(278528))
        with patch("vendor_placement.registration", return_value=[(b"flash:", 0x1234)]):
            self.assertRaises(ValueError, review_paths, b"")
