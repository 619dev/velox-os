import unittest

from initrd_range import cell, compare, observe
from rehearse import record


class InitrdRange(unittest.TestCase):
    def test_big_endian_cells(self):
        for raw in ("b6 cb a0 00", "00 00 00 00 b6 cb a0 00"):
            self.assertEqual(cell(raw), 0xb6cba000)
        for raw in ("", "00", "00 00 00 00 00", "notfound"):
            with self.assertRaises(ValueError):
                cell(raw)

    def test_different_interval_is_recorded(self):
        window = record("window")
        r = compare(0xb6cb9000, 0xb8000001, window)
        self.assertFalse(r["start_matches_ota_model"])
        self.assertEqual(r["start_delta_bytes"], -4096)
        self.assertEqual(r["end_margin_bytes"], -1)
        with self.assertRaises(ValueError):
            compare(10, 9, window)

    def test_check_device_before_privileged_read(self):
        calls = []

        def run(*args):
            if args == ("devices", "-l"):
                return "test device usb:1 transport_id:7"
            self.assertEqual(args[:3], ("-t", "7", "shell"))
            if args[3] == "getprop":
                return {"ro.product.model": "PJD110", "ro.boot.slot_suffix": slot,
                        "ro.build.fingerprint": record("receipt")["build"],
                        "sys.boot_completed": "1"}[args[4]]
            calls.append(args[3])
            return "b6 cb a0 00\nb7 ff ed 3d"

        slot = "_a"
        with self.assertRaises(ValueError):
            observe(run)
        self.assertEqual(calls, [])
        slot = "_b"
        self.assertTrue(observe(run)["start_matches_ota_model"])
        self.assertEqual(len(calls), 1)
        self.assertIn("linux,initrd-start", calls[0])
        self.assertIn("linux,initrd-end", calls[0])
