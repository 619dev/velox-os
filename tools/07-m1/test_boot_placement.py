import unittest

from boot_placement import observe, parse
from rehearse import record
from target.placement_replay import assess

HEADER = "b6 c3 f0 00\nb7 ff f1 20\nd0 0d fe ed 00 0e 1a bd\n"
ROWS = "  a8010000-a9c0ffff : Kernel code\n  aa000000-aa29ffff : Kernel data"


class Placement(unittest.TestCase):
    def setUp(self):
        self.window = record("window")
        self.sample = record("boot-placement")
        measured = record("measured-initrd")["direct"]
        self.window["velox"].update(dtb_start=measured["dtb"], ramdisk_start=measured["initrd"])

    def review(self):
        return assess(self.sample, record("initrd-range"), self.window,
                      record("image-v4")["original_arm64_memory_bytes"], 65536,
                      record("placement")["packed_board_bytes"])

    def test_inclusive_resource_ends(self):
        self.assertEqual(parse(HEADER + ROWS, self.window), self.sample)
        self.assertEqual(self.review()["velox_growth_bytes"], 327680)

    def test_missing_or_masked_resources_cannot_confirm_base(self):
        self.sample = parse(HEADER + "00000000-00000000 : Kernel code", self.window)
        self.assertEqual(self.sample["resources"], {})
        with self.assertRaises(ValueError):
            self.review()

    def test_reject_malformed_and_duplicate_resources(self):
        for raw in (HEADER.replace("d0", "00"), HEADER + ROWS + "\n" + ROWS,
                    HEADER + "123-100 : Kernel data", HEADER + "unrelated"):
            with self.assertRaises(ValueError):
                parse(raw, self.window)

    def test_each_edge_is_required(self):
        for name, key in (("kernel_code", "offset"), ("kernel_data", "length")):
            self.sample = record("boot-placement")
            self.sample["resources"][name][key] += 1
            with self.assertRaises(ValueError):
                self.review()

    def test_reject_inconsistent_inputs(self):
        for key, value in (("chosen", {}), ("fdt_bytes", None), ("fdt_bytes", 2097153)):
            self.sample = dict(record("boot-placement"), **{key: value})
            with self.assertRaises(ValueError):
                self.review()

    def test_identity_change_invalidates_observation(self):
        slots = iter(["_b", "_a"])

        def run(*args):
            if args == ("devices", "-l"):
                return "test device usb:1 transport_id:4"
            self.assertEqual(args[:3], ("-t", "4", "shell"))
            if args[3] == "getprop":
                if args[4] == "ro.boot.slot_suffix":
                    return next(slots)
                return {"ro.product.model": "PJD110", "ro.build.fingerprint": record("receipt")["build"],
                        "sys.boot_completed": "1"}[args[4]]
            self.assertIn("-N8 /sys/firmware/fdt", args[3])
            return HEADER + ROWS

        with self.assertRaisesRegex(ValueError, "slot_suffix"):
            observe(run)

    def test_virtual_tree_replay(self):
        result = record("placement-replay")
        self.assertTrue(result.pop("direct")["worker_ready"])
        self.assertTrue(result.pop("silent")["run_id_matched"])
        self.assertEqual(self.review(), result)
        self.assertFalse(result["physical_dtb_address_verified"])
