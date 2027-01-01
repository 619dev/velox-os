# SPDX-License-Identifier: AGPL-3.0-only
from copy import deepcopy
import struct
import unittest
from unittest.mock import patch

from init_repack import NEW_LENGTH, SIZE, manifest_for, verify
from rehearse import record
from repack_visit import checked_roundtrip


class RepackTests(unittest.TestCase):
    def test_separate_manifest(self):
        images = {"init_boot": {"size": 1, "sha256": "test"}, "boot": {}}
        middle = manifest_for(images, b"x")
        self.assertNotEqual(middle["init_boot"], images["init_boot"])
        self.assertEqual(middle["boot"], images["boot"])
        self.assertEqual(images["init_boot"]["sha256"], "test")

    def test_receipt_requires_two_states(self):
        proof = record("init-repack-device")
        result = checked_roundtrip(proof)
        self.assertTrue(result["different_compressed_content_restored"])
        self.assertFalse(result["failed_boot_recovery_verified"])
        self.assertFalse(result["velox_boot_verified"])
        for key in ("different_content_readback", "original_readback", "temporary_record_removed",
                    "first", "final", "intermediate", "second"):
            bad = deepcopy(proof)
            del bad[key]
            self.assertRaises(ValueError, checked_roundtrip, bad)
        for phase in ("intermediate", "final"):
            bad = deepcopy(proof)
            bad[phase]["boot_matches"]["init_boot"] = False
            self.assertRaises(ValueError, checked_roundtrip, bad)
        self.assertRaises(ValueError, checked_roundtrip, dict(proof, acknowledged_transfers=True))
        self.assertRaises(ValueError, checked_roundtrip, dict(proof, intermediate=proof["final"]))

    @patch("init_repack.extent", return_value=3436544)
    @patch("init_repack.envelope", return_value=b"footer")
    @patch("init_repack.stream", return_value=b"same")
    def test_only_length_and_stream_may_change(self, stream, envelope, extent):
        original = bytearray(SIZE)
        struct.pack_into("<I", original, 12, record("modified-init")["header"]["ramdisk_bytes"])
        trial = original.copy()
        struct.pack_into("<I", trial, 12, NEW_LENGTH)
        self.assertTrue(verify(original, trial)["archive_identical"])
        for offset in (0, 11, 16, 4095, extent.return_value, SIZE-1):
            changed = trial.copy()
            changed[offset] ^= 1
            self.assertRaises(ValueError, verify, original, changed)
        stream.side_effect = [b"old", b"new"]
        self.assertRaises(ValueError, verify, original, trial)
