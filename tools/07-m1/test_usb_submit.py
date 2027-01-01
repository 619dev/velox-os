import unittest

from rehearse import record
from target.usb_completion import queue_offset
from target.usb_submit import event_queue, start_result


class SubmitTests(unittest.TestCase):
    def test_poll_and_status_are_separate(self):
        for status in range(16):
            for active in (0, 0x400):
                final = status << 12 | active
                for polls in ([0], [0x400]*1000 + [0], [0x400]*1001):
                    result = start_result(polls, final)
                    self.assertEqual(result["poll_saw_clear"], polls[-1] == 0)
                    self.assertEqual(result["final_active"], bool(active))
                    self.assertEqual(result["status_passed"], status == 0)

    def test_invalid_read_sequences(self):
        for samples in ([], [0, 0], [0x400], [0x400]*1002, [True], [-1], [2**32]):
            self.assertRaises(ValueError, start_result, samples, 0)
        for bad in (-1, True, 2**32):
            self.assertRaises(ValueError, start_result, [0], bad)
            self.assertRaises(ValueError, event_queue, bad)

    def test_all_endpoint_event_types(self):
        for physical in range(32):
            for kind in range(16):
                event = (kind << 6) | (physical << 1)
                self.assertIsNone(event_queue(event | 1))
                if physical < 2 or kind != 1:
                    self.assertIsNone(event_queue(event))
                else:
                    ep, direction = divmod(physical, 2)
                    self.assertEqual(event_queue(event), queue_offset(ep | direction << 7))

    def test_submission_report(self):
        report = record("usb-protocol")
        sub = report["submission"]
        self.assertEqual(sub["completion_head_offset"], report["completion"]["request_head_offset"])
        self.assertEqual(sub["busy_control"], start_result([0x400]*1001, 0x400))
        self.assertFalse(sub["actual_hardware_order_verified"])
        self.assertEqual(set(sub["routes"]), {"start_poll", "start_no_poll", "update", "release"})
        for name, path in sub["routes"].items():
            self.assertFalse(path["completion_builder"])
            self.assertEqual(path["request_enqueue"], name != "release")
            self.assertEqual(path["command_poll"], name == "start_poll")
