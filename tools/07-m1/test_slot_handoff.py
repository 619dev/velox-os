import unittest

from boot_storage import CONTROLLER, PARTS, observe
from rehearse import record
from slot_handoff import ACTIVE, active_changes, review_handoff


class HandoffTests(unittest.TestCase):
    def test_suffixes(self):
        flags = {"boot_a": ACTIVE, "boot_b": ACTIVE, "abl_b": 0, "misc": ACTIVE, "x_bak": 0}
        self.assertEqual(active_changes(flags, "_b", 2), ["boot_a", "abl_b", "misc"])
        self.assertEqual(active_changes(flags, "_a", 1), ["boot_b", "misc"])
        self.assertEqual(flags["boot_a"], ACTIVE)
        for bit in range(64):
            if bit != 50:
                self.assertEqual(active_changes({"boot_a": 1 << bit, "boot_b": ACTIVE | 1 << bit},
                                                "_b", 2), [])

    def test_unconfirmed_inputs(self):
        for suffix, lun in (("_a", 2), ("_b", 1), ("b", 2), ("_b", None), ("_a", True)):
            self.assertRaises(ValueError, active_changes, {"boot_b": ACTIVE}, suffix, lun)
        for entries in ({}, {"": 1}, {"boot_b": -1}, {"boot_b": 1 << 64}, {"x"*37: 0}):
            self.assertRaises(ValueError, active_changes, entries, "_b", 2)
        self.assertRaises(ValueError, review_handoff, bytes(500000))

    def test_record(self):
        report = record("slot-guard")
        check = report["loader_check"]
        cases = check["synthetic_boot_pairs"]
        self.assertEqual(sum(cases.values()), report["active_scan"]["matching_current_slot"])
        self.assertEqual(cases, {"clear_boot_a": 384, "unchanged": 768})
        self.assertFalse(check["actual_boot_lun_verified"] or check["live_active_bits_verified"]
                         or check["persistent_write_ruled_out"])


class StorageTests(unittest.TestCase):
    def run_check(self, *, alias=False, controller=CONTROLLER, slot="_b"):
        props = {"ro.product.model": "PJD110", "ro.boot.slot_suffix": slot,
                 "ro.build.fingerprint": record("receipt")["build"], "ro.boot.bootdevice": CONTROLLER,
                 "ro.bootmode": "normal", "sys.boot_completed": "1"}

        def run(*args):
            if args == ("devices", "-l"):
                return "private device usb:1 transport_id:3"
            self.assertEqual(args[:3], ("-t", "3", "shell"))
            if args[3] == "getprop":
                return props[args[4]]
            self.assertEqual(args[3:5], ("readlink", "-f"))
            node = args[-1].split("/")[-1]
            if node in PARTS:
                return "/dev/block/sde" + str(1 if alias else PARTS.index(node)+1)
            return f"/sys/devices/platform/soc/{controller}/block/sde/{node}"

        return observe(run)

    def test_storage(self):
        self.assertEqual(self.run_check(), record("boot-storage"))
        self.assertRaises(ValueError, self.run_check, alias=True)
        self.assertRaises(ValueError, self.run_check, controller="other.ufshc")
        self.assertRaises(ValueError, self.run_check, slot="_a")
