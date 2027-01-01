# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import Mock, patch

from cold_return import Endpoint
from vendor_pair import compare, sample


class VendorPairTests(unittest.TestCase):
    before = Endpoint("private", 9, 101, "transport_id:1")
    after = Endpoint("private", 9, 102, "transport_id:2")

    def test_boundaries(self):
        block = bytearray(4096)
        for pos in (0, 25, 26, 547, 548, 557, 558, 4095):
            block[pos] = 1
        self.assertEqual(compare(self.before, self.after, bytes(4096), bytes(block)),
                         dict(prefix_changes=2, flag_changes=2, other_changes=4, writes_excluded=False))
        self.assertFalse(compare(self.before, self.after, bytes(block), bytes(block))["writes_excluded"])
        self.assertRaises(ValueError, compare, self.before, self.after, bytes(4095), bytes(block))

    def test_invalid_return(self):
        for after in (self.before, Endpoint("other", 9, 102, "transport_id:2"),
                      Endpoint("private", 8, 102, "transport_id:2"),
                      Endpoint("private", 9, 101, "transport_id:2"),
                      Endpoint("private", 9, 102, "transport_id:1")):
            self.assertRaises(ValueError, compare, self.before, after, bytes(4096), bytes(4096))

    def test_unstable_or_changed_phone(self):
        with patch("vendor_pair.read_pair", return_value=[bytes(4096), b"x"*4096]):
            self.assertRaises(ValueError, sample, self.before, {})
        for listing in ("other device usb:1 transport_id:1", "private device usb:1 transport_id:2"):
            run = Mock(return_value=listing)
            self.assertRaises(ValueError, sample, self.before, {}, run)
            run.assert_called_once_with("devices", "-l")
