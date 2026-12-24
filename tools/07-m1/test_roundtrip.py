import json
from pathlib import Path
import unittest

from device import PARTS, PROPS
from roundtrip import compare

ROOT = Path(__file__).resolve().parents[2] / "docs/07-m1"


class RoundTrip(unittest.TestCase):
    def setUp(self):
        self.fb = json.loads((ROOT / "fastboot.json").read_text())
        self.receipt = json.loads((ROOT / "receipt.json").read_text())
        props = dict.fromkeys(PROPS, "")
        props.update({"ro.product.model": "PJD110", "ro.product.device": "OP5929L1",
                      "ro.product.odm.device": "OP5929L1", "ro.product.vendor.device": "OP595DL1",
                      "ro.crdroid.device": "waffle", "ro.lineage.device": "waffle",
                      "ro.soc.model": "SM8650", "ro.product.cpu.abi": "arm64-v8a",
                      "ro.board.platform": "pineapple", "ro.build.ab_update": "true",
                      "ro.virtual_ab.enabled": "true", "ro.boot.slot_suffix": "_b",
                      "ro.build.fingerprint": self.receipt["build"], "ro.build.version.incremental": "92",
                      "ro.crdroid.build.version": "12.11", "ro.build.date.utc": "1783099710",
                      "ro.build.version.sdk": "36", "ro.build.version.security_patch": "2026-06-01",
                      "ro.boot.flash.locked": "1", "ro.boot.vbmeta.device_state": "locked",
                      "ro.boot.verifiedbootstate": "green"})
        self.data = dict(properties=props, partitions=sorted(PARTS), kernel="fixture", selinux="Enforcing")

    def test_conflicting_reports(self):
        result = compare(self.data, self.data, self.fb, self.receipt)
        self.assertTrue(result["android_disagrees"])
        self.assertTrue(result["bootloader_unlocked"])
        self.assertEqual(result["marked_unbootable"], ["a"])
        self.assertFalse(result["temporary_boot_verified"])
        self.assertFalse(result["independent_recovery_verified"])

    def test_reject_mismatch(self):
        for key, value in (("is-userspace", "yes"), ("current-slot", "a"), ("unlocked", None),
                           ("slot-unbootable:b", "yes"), ("partition-size:boot_b", "0x800000")):
            with self.subTest(key=key):
                self.assertRaises(ValueError, compare, self.data, self.data,
                                  self.fb | {key: value}, self.receipt)
        self.assertRaises(ValueError, compare, self.data, self.data | {"kernel": "changed"},
                          self.fb, self.receipt)

    def test_no_boot_inference(self):
        result = compare(self.data, self.data, self.fb | {"unlocked": "no", "supports-boot": "yes"},
                         self.receipt)
        self.assertFalse(result["bootloader_unlocked"])
        self.assertFalse(result["android_disagrees"])
        self.assertFalse(result["temporary_boot_verified"])
