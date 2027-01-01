# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest
from unittest.mock import patch

from rehearse import record
from temporary_risk import review
from vendor_io import dispatch, evidence, read_outcomes


def fixture(ops):
    pe = bytearray(0x1b348)
    for pc, op in ops.items():
        struct.pack_into("<I", pe, pc, op)
    return pe


class VendorIOTests(unittest.TestCase):
    def test_read_error_early_return_changes_assessment(self):
        ops = {0x1b194: 0xb4000240, 0x1b340: 0xd65f03c0}
        self.assertEqual(read_outcomes(fixture(ops)), record("vendor-io")["read_result"])
        # Only the read failure arm skips the write.
        ops[0x1b1d4] = 0x14000000 | ((0x1b340 - 0x1b1d4)//4)
        self.assertRaises(ValueError, read_outcomes, fixture(ops))

    def test_dispatch_is_separate_from_request(self):
        ops = {0x1ae64: 0xb4000460, 0x1aea0: 0x1400003f, 0x1aefc: 0x54fffb60,
               0x1af00: 0x350002a8, 0x1afc0: 0xd65f03c0}
        self.assertEqual(dispatch(fixture(ops)), record("vendor-io")["media_call_reachable"])
        del ops[0x1aefc]
        self.assertRaises(ValueError, dispatch, fixture(ops))

    def test_unreviewed_firmware(self):
        self.assertRaises(ValueError, evidence, bytes(278528))

    def test_vendor_risk_independent_of_gpt(self):
        report = review()
        self.assertIs(report["vendor_partition_write_possible"], True)
        self.assertIs(report["persistent_write_ruled_out"], False)
        data = record("vendor-io")
        self.assertFalse(data["actual_write_verified"] or data["native_boot_verified"])
        for change in ({"partition": "other"}, {"persistent_write_ruled_out": True},
                       {"media_call_reachable": {"one_match": False}}):
            with patch("temporary_risk.record", side_effect=lambda key:
                       data | change if key == "vendor-io" else record(key)):
                self.assertRaises(ValueError, review)
