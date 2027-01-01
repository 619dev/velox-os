# SPDX-License-Identifier: AGPL-3.0-only
from itertools import product
import unittest
from unittest.mock import patch

from first_boot import CHAIN, check_binding
from pair_replay import BLOCK, order, transition


class PairTests(unittest.TestCase):
    def test_prefix_counts_match_exhaustive_two_file_model(self):
        # Compare the arithmetic shortcut with every prefix of small synthetic files.
        for bits in product((0, 1), repeat=6):
            if not any(bits[:3]) or not any(bits[3:]):
                continue
            old = bytes(6 * BLOCK)
            new = b"".join(bytes([v]) * BLOCK for v in bits)
            half = len(old)//2
            actual = order(transition(old[:half], new[:half]), transition(old[half:], new[half:]))
            expected = dict.fromkeys(actual, 0)
            for offset in range(0, len(old)+1, BLOCK):
                state = new[:offset] + old[offset:]
                if state == old:
                    expected["source"] += 1
                elif state == new:
                    expected["target"] += 1
                elif state == new[:half] + old[half:]:
                    expected["mismatched"] += 1
                else:
                    expected["partial"] += 1
            self.assertEqual(expected, actual)

    def test_invalid_extents(self):
        for before, after in [(b"x", b"y"), (bytes(BLOCK), bytes(BLOCK)), (b"", b""),
                              (bytes(BLOCK), bytes(2*BLOCK))]:
            with self.assertRaises(ValueError):
                transition(before, after)

    @patch("first_boot.matches", return_value=True)
    @patch("first_boot.recovery_key", return_value=b"new")
    @patch("first_boot.metadata")
    def test_policy_and_extent(self, metadata, key, matches):
        chain = dict.fromkeys(CHAIN, b"new")
        hashes = {"init_boot": (BLOCK,), "vendor_boot": (2*BLOCK,)}
        metadata.return_value = b"pub", 0, 0, chain, hashes
        self.assertEqual(check_binding(None, None, None, None, BLOCK), chain)
        for flags, recovery, length in ((3, b"new", BLOCK), (0, b"old", BLOCK), (0, b"new", BLOCK*2)):
            metadata.return_value = b"pub", 0, flags, dict(chain, recovery=recovery), hashes
            with self.assertRaises(ValueError):
                check_binding(None, None, None, None, length)
