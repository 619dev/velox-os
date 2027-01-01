import struct
import unittest

from rehearse import record
from target.usb_completion import device_event, queue_offset, reply_event


class CompletionTests(unittest.TestCase):
    def test_separate_heads(self):
        heads = {queue_offset(ep | direction) for ep in range(16) for direction in (0, 128)}
        self.assertEqual(heads, set(range(0x7b8, 0x9b8, 16)))
        self.assertEqual(queue_offset(0x81), 0x7e8)
        for bad in (-1, True, 16, 0xff, 256):
            self.assertRaises(ValueError, queue_offset, bad)

    def test_device_layout(self):
        for direction in (0, 1):
            for status, expected in enumerate((3, 1, 2, 0, 3, 3)):
                raw = struct.pack("<QIB3xI4xQ", 4, status, 1, direction, 0x1234)
                event = device_event(raw)
                self.assertEqual(struct.unpack("<IB3xQQ", event),
                                 (expected, 1 + 128*direction, 4, 0x1234))

    def test_status_and_count_are_independent(self):
        for count in range(5):
            for status in range(5):
                for mode in (False, True):
                    case = reply_event(count, status, data_mode=mode)
                    self.assertEqual(case["complete_count"], count == 4)
                    self.assertEqual(case["reported_bytes"], count)
                    request = "data" if mode else "command"
                    self.assertEqual(case["receive_request"], request if status == 1 else None)

    def test_reject_out_of_scope(self):
        for bad in (bytes(31), bytes(33), bytes(32), struct.pack("<QIB3xI4xQ", 4, 1, 1, 2, 0)):
            self.assertRaises(ValueError, device_event, bad)
        for bad in (True, -1, 5):
            self.assertRaises(ValueError, reply_event, bad, 1)
            self.assertRaises(ValueError, reply_event, 4, bad)

    def test_record(self):
        data = record("usb-protocol")["completion"]
        self.assertEqual(data["normal"], reply_event(4, 1))
        self.assertEqual(data["short_control"], reply_event(2, 1))
        self.assertEqual(data["request_head_offset"], queue_offset(data["endpoint"]))
        self.assertFalse(data["hardware_completion_observed"] or data["host_receipt_verified"])
