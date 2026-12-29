import unittest

from rehearse import record
from slot_update import review_update, write_candidates


class SlotUpdateTests(unittest.TestCase):
    def setUp(self):
        self.b = (b"B"*16, 0x47 << 48)
        self.stable = [self.b, (b"C"*16, 0)]

    def test_fresh_snapshot_skips_both_media_passes(self):
        # An early comparison exit says nothing about consistency on media.
        media = [self.b, (b"C"*16, 1)]
        result = write_candidates(self.stable, self.stable, 0, media, media)
        self.assertEqual(result, dict(comparison_exit=True, flush_reached=False, write_candidates=[]))

    def test_only_selected_bit_55_is_cleared(self):
        guid, flags = self.b
        for bit in range(64):
            work = [(guid, flags ^ (1 << bit)), self.stable[1]]
            before = work.copy()
            result = write_candidates(work, self.stable, 0, self.stable, self.stable)
            self.assertEqual(result["comparison_exit"], bit == 55)
            self.assertEqual(result["write_candidates"], [] if bit == 55 else ["primary", "backup"])
            self.assertEqual(work, before)

    def test_copies_checked_independently(self):
        changed = [self.b, (b"C"*16, 1 << 55)]
        for primary in (self.stable, changed):
            for backup in (self.stable, changed):
                result = write_candidates(changed, self.stable, 0, primary, backup)
                expected = (["primary"] if primary == self.stable else [])
                if backup == self.stable:
                    expected.append("backup")
                self.assertFalse(result["comparison_exit"])
                self.assertTrue(result["flush_reached"])
                self.assertEqual(result["write_candidates"], expected)

    def test_reject_unsupported_inputs(self):
        for selected in (True, -1, 2):
            self.assertRaises(ValueError, write_candidates, self.stable, self.stable,
                              selected, self.stable, self.stable)
        work = [self.b, (b"C"*16, 2)]
        for bad in ([], self.stable[::-1], [self.b, (bytes(16), 0)], [self.b, (b"C"*16, -1)],
                    [self.b, (b"C"*16, 1 << 64)], [self.b, (b"C", 0)]):
            self.assertRaises(ValueError, write_candidates, work, self.stable, 0, self.stable, bad)
        self.assertRaises(ValueError, review_update, bytes(500000))

    def test_record_preserves_uncertainty(self):
        report = record("slot-guard")
        update = report["update"]
        self.assertEqual(update["fresh_snapshot_equal_exits"], report["active_scan"]["matching_current_slot"])
        self.assertEqual(update["snapshot_bytes"], report["compared_bytes"])
        self.assertFalse(update["snapshot_freshness_verified"] or update["live_media_observed"]
                         or update["physical_write_verified"] or report["persistent_write_ruled_out"])
        for key, expected in (("neither", []), ("primary", ["primary"]), ("backup", ["backup"]),
                              ("both", ["primary", "backup"])):
            case = update["unrelated_attribute_drift"][key]
            self.assertEqual(case["write_candidates"], expected)
            self.assertTrue(case["flush_reached"])
