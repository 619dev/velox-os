import unittest

from initrd_range import compare
from rehearse import record
from target.measured_initrd import fixture


class MeasuredInitrd(unittest.TestCase):
    def setUp(self):
        self.window = record("window")
        self.measured = record("initrd-range")
        self.start = 0xb6c3f000
        self.end = 0xb7fff120

    def test_record_and_placement(self):
        self.assertEqual(compare(self.start, self.end, self.window), self.measured)
        ram = bytes(record("aligned-init")["combined_bytes"])
        config = b"x" * 351
        window, blob, report = fixture(self.window, self.measured, ram, config)
        self.assertEqual(len(blob), self.end-self.start)
        self.assertEqual(blob[-351:], config)
        self.assertEqual(report["synthetic_zero_bytes"], 504803)
        self.assertEqual(window["velox"]["dtb_start"], "0xb6a3e000")
        self.assertEqual(window["velox"]["ramdisk_start"], hex(self.start))
        self.assertEqual(self.window, record("window"))

    def test_reject_inconsistent_or_overlapping_intervals(self):
        for row in (dict(self.measured, initrd_bytes=1),
                    compare(self.start+1, self.end, self.window),
                    compare(0xaa2f0000, 0xaa2f1000, self.window),
                    compare(0xb8000000, 0xb8000008, self.window)):
            with self.assertRaises(ValueError):
                fixture(self.window, row, b"a", b"b")

    def test_reject_impossible_fill(self):
        short = compare(self.start, self.start+1, self.window)
        for row in (short, self.measured):
            with self.assertRaises(ValueError):
                fixture(self.window, row, b"a", b"b")

    def test_virtual_boot_at_measured_endpoints(self):
        report = record("measured-initrd")
        direct = report["direct"]
        self.assertEqual((direct["initrd"], direct["initrd_end"]), (hex(self.start), hex(self.end)))
        self.assertTrue(direct["worker_ready"] and direct["shutdown"])
        self.assertTrue(report["silent"]["run_id_matched"])
        self.assertEqual(report["silent"]["pid1_status"], "root-ro worker-ready")
        self.assertFalse(direct["native_boot_verified"] or report["phone_contents_reproduced"])
