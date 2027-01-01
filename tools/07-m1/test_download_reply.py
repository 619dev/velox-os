import unittest

from download_reply import completion, evidence, follow, stable_cases
from rehearse import record


class DownloadReplyTests(unittest.TestCase):
    def test_timer_and_immediate_paths(self):
        self.assertEqual(completion(1, []), "okay")
        for mode in (0, 2, 3, 255):
            self.assertEqual(completion(mode, []), "waiting")
            self.assertEqual(completion(mode, [1, 1]), "waiting")
            for clear in (0, 2, 255):
                self.assertEqual(completion(mode, [1, 1, clear]), "okay")
            self.assertEqual(completion(mode, [1, 1], failed_tick=1), "fail")

    def test_reject_inconsistent_history(self):
        for args in ((1, [1], None), (0, [0, 1], None), (0, [1, 1], 0),
                     (0, [0], 0), (0, [1], 1), (0, [True], None), (256, [], None)):
            self.assertRaises(ValueError, completion, *args[:2], failed_tick=args[2])
        self.assertRaises(ValueError, evidence, b"unknown")

    def test_wait_for_success_in_one_session(self):
        self.assertEqual(follow("waiting", 0, 0), "wait")
        self.assertEqual(follow("fail", 0, 0), "stop")
        self.assertEqual(follow("okay", 0, 0, exit_byte=1), "stop")
        self.assertEqual(follow("okay", 0, 0, same_session=False), "stop")
        self.assertRaises(ValueError, follow, "unknown", 0, 0)

    def test_transition_after_success(self):
        reply = completion(0, [1, 0])
        self.assertEqual(follow(reply, 0, 0), "lookup")
        self.assertEqual(follow(reply, 1, 0), "timer_eligible")
        self.assertEqual(follow(completion(1, []), 1, 1), "lookup")
        self.assertEqual(follow(completion(1, []), 1, 0), "timer_eligible")

    def test_pinned_report(self):
        report = record("download-reply")
        self.assertEqual(report["checked_routes"], 10)
        self.assertEqual(stable_cases(), report["stable_byte_pairs"])
        self.assertEqual(report["stable_byte_pairs"], dict(lookup=65281, wait=255))
        for key in ("timer_cancellation_verified", "actual_event_order_verified",
                    "persistent_write_ruled_out", "native_boot_verified"):
            self.assertFalse(report[key])
