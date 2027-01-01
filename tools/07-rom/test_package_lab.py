# SPDX-License-Identifier: AGPL-3.0-only
import unittest

import images  # Include the shared M1 helpers.
import package_lab as lab


def trace(events):
    return "".join(f"[   12.123] VXPKG {e}\n" for e in events)


class PackageLabTests(unittest.TestCase):
    def test_detect_overwrite_attempt(self):
        report = lab.classify(trace(lab.EXPECTED))
        self.assertTrue(report["overwrite_fallback_attempted"])
        for key in ("installed", "safe_to_install", "payload_fully_verified", "snapshot_prepared"):
            self.assertFalse(report[key])

    def test_fail_closed(self):
        good = trace(lab.EXPECTED)
        for event in lab.EXPECTED:
            with self.subTest(event=event), self.assertRaises(ValueError):
                lab.classify(good.replace("VXPKG " + event, "missing"))
        for other in ("target_b", "bad_signature", "ignored", "stopped", "unknown"):
            with self.subTest(other=other), self.assertRaises(ValueError):
                lab.classify(good + trace([other]))
        with self.assertRaises(ValueError):
            lab.classify(good + "Kernel panic")

    def test_stock_progress_is_not_acceptance(self):
        report = lab.classify(trace(lab.EXPECTED), stock=True)
        self.assertEqual(report["recovery"], "stock")
        self.assertFalse(report["whole_zip_verification_observed"])
        self.assertFalse(report["safe_to_install"])
        with self.assertRaises(ValueError):
            lab.classify(trace(lab.EXPECTED + ("bad_zip",)), stock=True)

    def test_synthetic_bcb(self):
        self.assertEqual(lab.MESSAGE[:64], b"boot-recovery".ljust(64, b"\0"))
        self.assertEqual(lab.MESSAGE[64:], b"recovery\n--update_package=/tmp/ota/rom.zip\n")
        self.assertEqual(lab.MISC, b"/dev/block/ram15")
