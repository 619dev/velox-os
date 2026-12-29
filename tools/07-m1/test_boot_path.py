import unittest
import unittest.mock

from boot_path import CHARGER, REGION, observe
from rehearse import record
from ram.warm import validate_warm


class BootPathTests(unittest.TestCase):
    def setUp(self):
        self.props = {"ro.product.model": "PJD110", "ro.crdroid.device": "waffle",
                      "ro.build.fingerprint": record("receipt")["build"], "ro.boot.slot_suffix": "_b",
                      "sys.boot_completed": "1", "ro.bootmode": "normal", "ro.boot.dtb_idx": "2",
                      "ro.boot.dtbo_idx": "11", "ro.boot.prjname": "22825"}

    def run_adb(self, *args):
        if args == ("devices", "-l"):
            return "private device usb:1 transport_id:7"
        self.assertEqual(args[:3], ("-t", "7", "shell"))
        if args[3] == "getprop":
            return self.props[args[4]]
        if args[3].startswith("if [ -r /sys/fs/pstore "):
            return "no"
        return {"uname -r": record("usb")["kernel"],
                "zcat /proc/config.gz | sha256sum": record("usb")["config_sha256"] + "  -",
                "ls -1 " + REGION: "size\nconsole-size\npmsg-size\nalloc-ranges",
                "ls -1 /sys/bus/platform/drivers/ramoops": "reserved-memory:ramoops_region",
                "grep -w pstore /proc/mounts": "pstore /sys/fs/pstore pstore rw 0 0",
                "ls -1 " + CHARGER + " 2>/dev/null || echo unavailable": "unavailable"}[" ".join(args[3:])]

    def test_read_only(self):
        self.assertEqual(observe(self.run_adb), record("boot-path"))

    def test_reject_other_boot(self):
        for key in self.props:
            with self.subTest(key=key), unittest.mock.patch.dict(self.props, {key: "other"}):
                self.assertRaises(ValueError, observe, self.run_adb)

    def test_two_boot_evidence(self):
        init = "Run /init as init process"
        lines = [init, "VELOX07 warm restart requested", init, "VELOX07 warm marker recovered",
                 "reboot: Power down"]
        validate_warm("\n".join(lines))
        for i in range(len(lines)):
            self.assertRaises(ValueError, validate_warm, "\n".join(lines[:i] + lines[i+1:]))
        for extra in (init, "Kernel panic", "VELOX07 reject read"):
            self.assertRaises(ValueError, validate_warm, "\n".join(lines + [extra]))
