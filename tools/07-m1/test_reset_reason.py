import struct
import unittest

from builtin.check import digest
from rehearse import record
from target.reset_reason import PMIC, RESET, check_blocks, module, sequence


class ResetReasonTests(unittest.TestCase):
    def test_all_sample_bytes(self):
        for raw in range(256):
            saved = 255 - raw
            case = sequence(saved, raw, True)
            self.assertEqual(case["project_reason"], saved // 2)
            self.assertEqual(case["abl_direct_reason"], raw // 2)
            self.assertEqual(case["expected_after_clear"], raw % 2)
            self.assertIsNone(sequence(saved, raw, False)["expected_after_clear"])

    def test_failed_reads_do_not_manufacture_zero(self):
        case = sequence(5, None, True)
        self.assertIsNone(case["abl_direct_reason"])
        self.assertIsNone(case["expected_after_clear"])
        self.assertEqual(case["project_reason"], 2)
        self.assertIsNone(sequence(None, 0, True)["project_reason"])
        for bad in (True, -1, 256, 0.0):
            self.assertRaises(ValueError, sequence, bad, 0, True)
            self.assertRaises(ValueError, sequence, 0, bad, True)
        self.assertRaises(ValueError, sequence, 0, 0, 1)

    def test_section_size_name_digest_and_instruction(self):
        image = bytes(range(32))
        volume = struct.pack("<I", 0x10000024) + image + bytes(4) + "Test\0".encode("utf-16le")
        args = (4, len(image), "Test", digest(image))
        self.assertEqual(module(volume, *args), image)
        for offset in (0, 3, 4, 35, 40):
            bad = bytearray(volume)
            bad[offset] ^= 1
            self.assertRaises(ValueError, module, bytes(bad), *args)
        check_blocks(image, {4: (0x07060504, 0x0b0a0908)})
        self.assertRaises(ValueError, check_blocks, image, {4: (0x07060504, 0x0b0a0909)})

    def test_record_matches_offline_model(self):
        report = record("window")["reset_reason"]
        self.assertEqual((report["reset_sha256"], report["pmic_sha256"]), (RESET, PMIC))
        self.assertEqual((report["revision"], report["read_shift"], report["clear_mask"]),
                         (0x10002, 1, 0xfe))
        self.assertEqual(report["synthetic"], dict(same=sequence(5, 5, True), changed=sequence(5, 2, True),
                         read_error=sequence(5, None, True), clear_error=sequence(5, 5, False)))
        for key in ("read_success_required_for_clear", "hardware_readback_verified",
                    "live_project_reason_verified", "independent_recovery_verified"):
            self.assertIs(report[key], False)
