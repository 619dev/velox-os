import hashlib
import json
import unittest
from unittest.mock import patch

import test_roundtrip
from bootloader_return import verify
from rehearse import record


class ReturnTests(unittest.TestCase):
    def setUp(self):
        fixture = test_roundtrip.RoundTrip()
        fixture.setUp()
        self.inventory = fixture.data
        self.baseline = hashlib.sha256(json.dumps(self.inventory, sort_keys=True).encode()).hexdigest()
        self.state = record("bootloader-return")["properties"]
        self.calls = 0

    def fake_adb(self, *args):
        if args == ("devices", "-l"):
            return "device-id device usb:1 transport_id:9"
        self.assertEqual(args[:3], ("-t", "9", "shell"))
        if args[3] == "getprop":
            if args[4] in self.state:
                self.calls += 1
                return self.state[args[4]]
            return self.inventory["properties"][args[4]]
        return {("uname", "-r"): self.inventory["kernel"], ("getenforce",): self.inventory["selinux"],
                ("ls", "-1", "/dev/block/by-name"): "\n".join(self.inventory["partitions"])}[args[3:]]

    def replay(self):
        with patch("bootloader_return.record", side_effect=lambda key: (
                {"android_inventory_sha256": self.baseline} if key == "roundtrip" else record(key))):
            return verify(self.fake_adb)

    def test_return(self):
        report = self.replay()
        self.assertEqual(self.calls, 8)
        self.assertEqual(report["slot"], "b")
        self.assertFalse(report["independent_recovery_verified"] or report["native_boot_verified"])
        self.assertEqual(record("bootloader-return")["android_inventory_sha256"],
                         record("roundtrip")["android_inventory_sha256"])

    def test_incomplete_or_unrelated_boot(self):
        for key, value in (("ro.bootmode", "recovery"), ("sys.boot_completed", "0"),
                           ("ro.boot.mode", "normal"), ("ro.boot.bootreason", "unknown")):
            with patch.dict(self.state, {key: value}):
                self.assertRaises(ValueError, self.replay)
        self.inventory["kernel"] = "different"
        self.assertRaises(ValueError, self.replay)
