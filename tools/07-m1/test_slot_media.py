import unittest

from rehearse import record
from slot_media import ACTIVE, review_media, simulate


class MediaTests(unittest.TestCase):
    def setUp(self):
        self.luns = {"abl_a": 4, "xbl_b": 2, "xbl_a": 1, "abl_b": 4}
        self.aligned = {"abl_a": 0, "xbl_b": ACTIVE, "xbl_a": 0, "abl_b": ACTIVE}

    def test_all_active_combinations(self):
        for mask in range(16):
            before = self.aligned.copy()
            units = set()
            for bit, name in enumerate(self.luns):
                if mask & (1 << bit):
                    before[name] ^= ACTIVE
                    units.add(self.luns[name])
            original = before.copy()
            result = simulate(self.luns, before, before, before, before)
            self.assertEqual(result["write_calls"], [[lun, key] for lun in sorted(units)
                                                     for key in ("primary", "backup")])
            self.assertEqual(result["flush_luns"], [1, 2, 4] if mask else [])
            self.assertEqual(result["differing_copies"], [])
            self.assertTrue(result["reference_matches"])
            self.assertEqual(before, original)

    def test_error_before_later_unit_leaves_retry_open(self):
        before = dict(self.aligned, xbl_a=ACTIVE, abl_a=ACTIVE)
        result = simulate(self.luns, before, before, before, before, fail=(1, "backup"))
        self.assertFalse(result["reference_matches"])
        self.assertEqual(result["flush_luns"], [])
        retry = result["same_ram_retry"]
        self.assertEqual(retry["write_calls"], [[1, "backup"], [4, "primary"], [4, "backup"]])
        self.assertEqual(retry["differing_copies"], [])

    def test_snapshot_only_tracks_copied_attributes(self):
        old = dict(self.aligned, abl_a=ACTIVE)
        result = simulate(self.luns, old, old, self.aligned, self.aligned)
        self.assertFalse(result["reference_matches"])
        self.assertEqual(result["write_calls"], [])
        self.assertEqual(result["flush_luns"], [1, 2, 4])

    def test_unrelated_media_drift_and_copy_order(self):
        old = dict(self.aligned, abl_a=ACTIVE)
        backup = dict(self.aligned, xbl_b=ACTIVE | 1)
        result = simulate(self.luns, old, old, old, backup)
        self.assertEqual(result["write_calls"], [[2, "backup"], [4, "primary"]])
        self.assertEqual(result["differing_copies"], [])

    def test_unsupported_or_unreached(self):
        a = self.aligned
        for bad in ({}, dict(self.luns, abl_b=True), dict(self.luns, abl_a=8)):
            self.assertRaises(ValueError, simulate, bad, a, a, a, a)
        for bad in ({}, dict(a, abl_b=-1), dict(a, abl_a=1 << 64)):
            self.assertRaises(ValueError, simulate, self.luns, a, a, bad, a)
        self.assertRaises(ValueError, simulate, self.luns, a, a, a, a, fail=(4, "primary"))
        self.assertRaises(ValueError, review_media, bytes(500000))

    def test_recorded_counterexamples(self):
        report = record("slot-guard")["ufs_media"]
        luns = record("boot-storage")["scsi_luns"]
        self.assertEqual(report["single_active_bit_drift"],
                         {n: [[v, "primary"], [v, "backup"]] for n, v in luns.items() if n != "boot_b"})
        for key, pending in (("primary", ["primary", "backup"]), ("backup", ["backup"])):
            case = report["abl_a_write_error"][key]
            self.assertEqual(case["flush_luns"], [1, 2])
            self.assertTrue(case["reference_matches"])
            self.assertEqual(case["differing_copies"], pending)
            self.assertEqual(case["same_ram_retry"], dict(write_calls=[], flush_luns=[],
                                                          reference_matches=True, differing_copies=pending))
        self.assertFalse(report["firmware_lun_mapping_verified"] or report["retry_observed"]
                         or report["live_media_verified"])
