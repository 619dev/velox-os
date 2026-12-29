import unittest

from boot_storage import CONTROLLER, PARTS, observe
from rehearse import record
from slot_handoff import ACTIVE, active_changes, lun_case, review_handoff, review_lun_query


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

    def test_lun_callback(self):
        for slot, expected in (("a", 1), ("b", 2)):
            for output in (None, 0, 1, 2, 3, 0xffffffff):
                for ok in (True, False):
                    result = lun_case(slot, 0x10003, ok, output)
                    self.assertTrue(result["wrapper_returns_zero"])
                    self.assertEqual(result["slot_matches"], output == expected)
                    self.assertEqual(result["confirmed_by_callback"], ok and output == expected)
                    self.assertFalse(any(lun_case(slot, 0x10002, ok, output).values()))
        for bad in (True, -1, 1 << 32, "2"):
            self.assertRaises(ValueError, lun_case, "b", 0x10003, True, bad)
        self.assertRaises(ValueError, review_lun_query, bytes(500000))
        query = record("slot-guard")["loader_check"]["ufs_query"]
        self.assertEqual(query["simulated_b"]["error_untouched"], lun_case("b", 0x10003, False, None))
        self.assertFalse(query["callback_observed"] or query["installed_protocol_verified"])

    def test_record(self):
        report = record("slot-guard")
        check = report["loader_check"]
        cases = check["synthetic_boot_pairs"]
        self.assertEqual(sum(cases.values()), report["active_scan"]["matching_current_slot"])
        self.assertEqual(cases, {"clear_boot_a": 384, "unchanged": 768})
        self.assertFalse(check["actual_boot_lun_verified"] or check["live_active_bits_verified"]
                         or check["persistent_write_ruled_out"])


class StorageTests(unittest.TestCase):
    def run_check(self, *, alias=False, controller=CONTROLLER, slot="_b", enabled=("unavailable",)*2):
        reads = iter(enabled)
        props = {"ro.product.model": "PJD110", "ro.boot.slot_suffix": slot,
                 "ro.build.fingerprint": record("receipt")["build"], "ro.boot.bootdevice": CONTROLLER,
                 "ro.bootmode": "normal", "sys.boot_completed": "1"}

        def run(*args):
            if args == ("devices", "-l"):
                return "private device usb:1 transport_id:3"
            self.assertEqual(args[:3], ("-t", "3", "shell"))
            if args[3] == "getprop":
                return props[args[4]]
            if args[3].startswith("cat "):
                if "/attributes/boot_lun_enabled " in args[3]:
                    return next(reads)
                self.assertIn("/unit_descriptor/boot_lun_id ", args[3])
                return "unavailable"
            self.assertEqual(args[3:5], ("readlink", "-f"))
            node = args[-1].split("/")[-1]
            if node in PARTS:
                disk = ("sdb" if node.endswith("_a") else "sdc") if node.startswith("xbl") else "sde"
                return "/dev/block/" + disk + str(1 if alias else PARTS.index(node)+1)
            disk = node[:3]
            lun = {"sdb": 1, "sdc": 2, "sde": 4}[disk]
            return f"/sys/devices/platform/soc/{controller}/host0/target0:0:0/0:0:0:{lun}/block/{disk}/{node}"

        return observe(run)

    def test_storage(self):
        self.assertEqual(self.run_check(), record("boot-storage"))
        self.assertRaises(ValueError, self.run_check, alias=True)
        self.assertRaises(ValueError, self.run_check, controller="other.ufshc")
        self.assertRaises(ValueError, self.run_check, slot="_a")

    def test_storage_selection_independent_of_scsi_paths(self):
        for value in (0, 1, 2):
            report = self.run_check(enabled=(f"0x{value:08X}",)*2)
            self.assertEqual(report["ufs_boot_lun_enabled"], value)
            self.assertEqual(report["scsi_luns"]["xbl_b"], 2)
            self.assertFalse(report["firmware_boot_lun_verified"])
        for bad in ("0x00000003", "2", "0x02", "0x00000002\nother"):
            self.assertRaises(ValueError, self.run_check, enabled=(bad, bad))
        self.assertRaises(ValueError, self.run_check, enabled=("0x00000001", "0x00000002"))
