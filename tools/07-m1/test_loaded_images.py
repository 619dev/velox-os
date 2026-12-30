import struct
import unittest
from itertools import permutations

from rehearse import record
from target.loaded_images import append, scenario


class LoadedImages(unittest.TestCase):
    def test_append_boundaries(self):
        for count in range(32):
            lengths = list(range(9000, 9000+count))
            table = append(8192, lengths)
            self.assertEqual(len(table), 1072)
            self.assertEqual(struct.unpack_from("<Q", table, 1064), (1+count,))
            self.assertEqual(struct.unpack_from("<QQQ", table, 296), (1, 1, 8192))
            for i, length in enumerate(lengths, 1):
                self.assertEqual(struct.unpack_from("<QQQ", table, 296+i*24),
                                 (i+1, i+1, length))

    def test_reject_invalid_sizes_and_excess_entries(self):
        for values in ([0], [-1], [True], [1 << 32], [8192]*32):
            with self.assertRaises(ValueError):
                append(8192, values)
        for size in (1631, 1 << 32):
            with self.assertRaises(ValueError):
                append(size, [])
        self.assertEqual(struct.unpack_from("<Q", append(1632, []), 312), (1632,))

    def test_no_companion_changes_the_download_comparison(self):
        inputs = {"dtbo": 4096, "init_boot": 16384, "vendor_boot": 1 << 27}
        for order in permutations(inputs.items()):
            result = scenario(8192, 8192, dict(order))
            self.assertEqual(result, dict(entries=4, first_length=8192,
                compared_if_loader_succeeds=4096, stage="modeled_lookups_present"))
        with self.assertRaises(ValueError):
            scenario(8192, 8192, {"boot": 32768})

    def test_count_is_not_a_lookup(self):
        data = record("download")
        report = data["image_table"]
        self.assertFalse(report["runtime_lengths_verified"] or report["loader_success_verified"])
        cases = report["cases"]
        self.assertEqual(len(cases), 8)
        for names, case in cases.items():
            self.assertEqual(case["first_length"], data["download_bytes"])
            self.assertEqual(case["compared_if_loader_succeeds"], data["download_bytes"]-4096)
            if case["entries"] < 3:
                self.assertEqual(case["stage"], "count_shortfall")
        self.assertEqual(cases["dtbo+init_boot"]["stage"], "vendor_lookup_missing")
        self.assertEqual(cases["dtbo+vendor_boot"]["stage"], "split_lookup_missing_if_boot_linux_reached")
        self.assertEqual(cases["vendor_boot+init_boot"]["entries"], 3)
