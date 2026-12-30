import unittest

from rehearse import record
from slot_snapshot import snapshot, synthetic_record, replay_b


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.boot = [synthetic_record(n, v) for n, v in
                     (("boot_a", 251), ("boot_b", 119), ("abl_b", 127))]

    def test_missing_record_still_has_lun_and_position(self):
        work, ref, count = snapshot([[], [None, self.boot[0]], [], [None]])
        self.assertEqual(count, 3)
        self.assertEqual(ref[:132], bytes(128) + (1).to_bytes(4, "little"))
        self.assertEqual(ref[132:260], self.boot[0])
        self.assertEqual(ref[392:396], (3).to_bytes(4, "little"))
        self.assertEqual(ref[396:], bytes(33792-396))
        work[-1] = 1
        self.assertEqual(ref[-1], 0)

    def test_global_limit_across_units(self):
        rows = [[None]*253, self.boot]
        self.assertTrue(replay_b(rows)["active_equal"])
        rows.append([self.boot[0]])
        self.assertEqual(snapshot(rows)[2], 256)
        with self.assertRaisesRegex(ValueError, "truncated"):
            replay_b(rows)

    def test_incomplete_or_ambiguous_selection(self):
        for rows in ([None] + self.boot[1:], self.boot + self.boot, self.boot[:2]):
            with self.assertRaises(ValueError):
                replay_b([rows])
        with self.assertRaises(ValueError):
            snapshot([[bytes(127)]])

    def test_nonboot_drift_distinguishes_comparisons(self):
        result = replay_b([[None], self.boot, [synthetic_record("other", 4)]])
        self.assertTrue(result["clear_equal"])
        self.assertFalse(result["active_equal"])

    def test_report_limits(self):
        data = record("temporary-risk")["measured_state"]["snapshot_replay"]
        self.assertFalse(data["actual_enumeration_verified"])
        for key, count in (("one_handle_per_partition", 145), ("extra_failed_lookup_per_unit", 151)):
            self.assertEqual(data[key], dict(handles=count, clear_equal=True, active_equal=True))
