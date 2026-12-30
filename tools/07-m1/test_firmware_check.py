import unittest

from boot_storage import CONTROLLER, ROOT
from firmware_check import TARGETS, observe
from rehearse import record


class FirmwareTests(unittest.TestCase):
    def setUp(self):
        self.props = {"ro.product.model": "PJD110", "ro.boot.slot_suffix": "_b",
                      "ro.build.fingerprint": record("receipt")["build"],
                      "ro.boot.bootdevice": CONTROLLER, "sys.boot_completed": "1"}
        self.nodes = {"abl_b": "sde1", "uefi_b": "sde2", "xbl_config_b": "sdc1"}
        self.readable = False
        self.sectors = self.row = "unknown"
        self.uid = "2000"
        self.hashes = []
        self.mismatch = False

    def adb(self, *args):
        if args == ("devices", "-l"):
            return "private device usb:1 transport_id:4"
        self.assertEqual(args[:3], ("-t", "4", "shell"))
        cmd = args[3]
        if cmd == "id":
            return self.uid
        if cmd == "getprop":
            return self.props[args[4]]
        if cmd == "readlink":
            node = args[5].split("/")[-1]
            if node in self.nodes:
                return "/dev/block/" + self.nodes[node]
            disk = node[:3]
            lun = 4 if disk == "sde" else 2
            return f"{ROOT}/host0/target0:0:0/0:0:0:{lun}/block/{disk}/{node}"
        if cmd.startswith("cat /sys/class/block/"):
            return self.sectors
        if cmd.startswith("grep -E "):
            return self.row
        if cmd.startswith("test -r "):
            return "readable" if self.readable else "unavailable"
        name = list(TARGETS)[len(self.hashes)]
        _, length, expected = TARGETS[name]
        self.assertEqual(cmd, f"set -o pipefail; dd if=/dev/block/{self.nodes[name]} "
                              f"bs=4096 count={length//4096} 2>/dev/null | sha256sum")
        self.hashes.append(name)
        return ("0"*64 if self.mismatch else expected) + "  -"

    def test_unavailable_does_not_attempt_raw_reads(self):
        self.assertEqual(observe(self.adb, compare=True), record("firmware-check"))
        self.readable = True
        observe(self.adb, compare=True)
        self.sectors = "8192"
        observe(self.adb)
        self.assertFalse(self.hashes)

    def test_bounded_comparison_is_not_runtime_proof(self):
        self.readable = True
        self.sectors = "8192"
        for mismatch in (False, True):
            self.mismatch = mismatch
            self.hashes.clear()
            result = observe(self.adb, compare=True)
            self.assertEqual(self.hashes, list(TARGETS))
            self.assertIs(result["running_firmware_verified"], False)
            for part in result["partitions"].values():
                self.assertEqual(part["ota_extent"], "different" if mismatch else "match")

    def test_wrong_identity_or_extent(self):
        self.readable = True
        for value in ("0", "16", "1;echo", "-1"):
            self.sectors = value
            self.assertRaises(ValueError, observe, self.adb, compare=True)
        self.sectors = "8192"
        self.uid = "0"
        self.assertRaises(ValueError, observe, self.adb, compare=True)
        self.uid = "2000"
        for bad in ("sde1", "sdc2", "sde0", "sde2;echo"):
            self.nodes["uefi_b"] = bad
            self.assertRaises(ValueError, observe, self.adb, compare=True)
        self.assertFalse(self.hashes)

    def test_partition_list_matches_exact_device(self):
        from firmware_check import capacity
        self.row = "8 1 4096 sde1"
        shell = lambda cmd: self.adb("-t", "4", "shell", cmd)
        self.assertEqual(capacity(shell, "sde1"), 4194304)
        self.assertRaises(ValueError, capacity, shell, "sde2")
