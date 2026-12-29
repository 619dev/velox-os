# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from rehearse import record
from target.download import check, handler, sizes
from target.image_v4 import encode
from target.quiet import MARKER, capture, evidence
from test_image_v4 import flip, image


class Download(unittest.TestCase):
    def test_length_edges(self):
        self.assertEqual(sizes(8192, 8192, 8192), 4096)
        self.assertEqual(sizes(8192, 8191, 8192), 4095)
        for args in ((1631, 1631, 8192), (8192, 4096, 8192), (8192, 8193, 16384),
                     (8192, 8192, 8191), (1 << 32, 8192, 1 << 33)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                sizes(*args)

    def test_wrong_abl(self):
        with self.assertRaisesRegex(ValueError, "ABL mismatch"):
            handler(bytes(278528))

    @patch("target.download.handler")
    def test_header_and_padding(self, _):
        fast = record("fastboot")
        payload = encode(image(), 123)
        self.assertTrue(check(b"", payload, fast)["header_unchanged"])
        for bad in (flip(payload, 1579), flip(payload, 1580), payload[:-1], payload+b"x"):
            with self.assertRaises(ValueError):
                check(b"", bad, fast)
        for override in (dict(unlocked="no"), {"is-userspace": "yes"}):
            with self.assertRaises(ValueError):
                check(b"", payload, dict(fast, **override))

    def test_download_record(self):
        audit = record("download")
        self.assertEqual(audit["payload_sha256"], record("image-v4")["payload_sha256"])
        self.assertEqual(audit["download_bytes"], record("image-v4")["payload_bytes"])
        self.assertEqual(audit["recorded_download_limit"], int(record("fastboot")["max-download-size"]))
        self.assertEqual(audit["compared_bytes_if_length_preserved"], audit["download_bytes"] - 4096)
        self.assertTrue(audit["slot_metadata_update_possible"])
        for key in ("bootloader_acceptance_verified", "temporary_boot_verified", "post_load_length_observed"):
            self.assertIs(audit[key], False)

    def test_silent_evidence(self):
        stop = b"\nreboot: Power down"
        self.assertEqual(evidence(MARKER+stop, "board")["marker_count"], 1)
        self.assertRaises(ValueError, evidence, stop, "wrong-slot")
        for bad in (stop, MARKER, stop+MARKER, MARKER*2+stop, MARKER+stop*2,
                    MARKER+b"Oops:"+stop, b"Kernel panic"+MARKER+stop):
            with self.assertRaises(ValueError):
                evidence(bad, "board")
        with self.assertRaises(ValueError):
            evidence(MARKER+stop, "wrong-slot")
        with self.assertRaises(ValueError):
            capture(["-serial", "stdio"], "board")

    def test_direct_silent_record(self):
        for mode, report in record("direct").items():
            self.assertEqual(report["silent"]["marker_count"], int(mode == "board"))
            self.assertTrue(report["silent"]["shutdown"])
            self.assertGreater(report["silent"]["console_bytes"], 0)
