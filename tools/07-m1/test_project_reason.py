import unittest
import zlib
from unittest.mock import patch

from rehearse import record
from target.project_reason import PROJECT, check_protocol, project_image, reason_byte


class ProjectTests(unittest.TestCase):
    def test_only_low_byte_of_shared_word(self):
        for value in range(256):
            shared = bytearray([255]*100)
            shared[56] = value
            self.assertEqual(reason_byte(bytes(shared)), value)
        for bad in (bytes(99), bytes(101), None):
            self.assertRaises(ValueError, reason_byte, bad)

    def test_reject_unknown_images(self):
        self.assertRaisesRegex(ValueError, "unreviewed UEFI", project_image, b"")
        self.assertRaisesRegex(ValueError, "different ABL", check_protocol, b"", b"")

    def test_volume_bounds(self):
        from boot_selection import UEFI
        with patch("target.project_reason.digest", return_value=UEFI):
            for size in (3907591, 3907593):
                stream = zlib.compress(bytes(size), wbits=31)
                self.assertRaisesRegex(ValueError, "unexpected second", project_image, bytes(0x1932a0)+stream)
            stream = zlib.compress(bytes(3907592), wbits=31)
            self.assertRaisesRegex(ValueError, "wrong PE section", project_image, bytes(0x1932a0)+stream)
            for invalid in (stream[:-1], stream+b"x"):
                self.assertRaisesRegex(ValueError, "unexpected second", project_image, bytes(0x1932a0)+invalid)

    def test_record(self):
        report = record("window")["project_reason"]
        self.assertEqual(report["module_sha256"], PROJECT)
        self.assertTrue(report["project_guid_matches"] and report["reset_guid_matches"])
        self.assertEqual((report["shared_item"], report["shared_bytes"], report["reason_offset"]),
                         (0x87, 100, 56))
        self.assertEqual(report["synthetic_low_byte"], 2)
        self.assertTrue(report["conditional_edl_request"] and report["volume_check_before_registration"])
        for key in ("observed_reset_path_verified", "live_reason_verified", "independent_recovery_verified"):
            self.assertIs(report[key], False)
