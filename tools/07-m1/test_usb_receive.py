import unittest

from rehearse import record
from usb_receive import CAPS, dispatch, evidence, replay


class ReceiveTests(unittest.TestCase):
    def test_boundaries(self):
        for cap in CAPS:
            for delta, requests, last in ((-1, 1, cap-1), (0, 1, cap), (1, 2, 1)):
                data = bytes(cap + delta - 1) + b"x"
                self.assertEqual(replay(data, cap), dict(requests=requests, final_bytes=last,
                                                         dispatch_bytes=len(data)))

    def test_short_first_and_invalid_completions(self):
        data = b"ANDROID!" + bytes(101)
        self.assertEqual(replay(data, CAPS[0], short=8)["final_bytes"], 101)
        for bad in (True, -1, 0, len(data)+1):
            self.assertRaises(ValueError, replay, data, CAPS[0], short=bad)
        self.assertRaises(ValueError, replay, b"", CAPS[0])
        self.assertRaises(ValueError, replay, data, 1024)

    def test_header_shift_truncation_and_changed_byte(self):
        data = b"ANDROID!"
        memory = b"x" + data + b"y"
        dispatch(memory, 1, 8, data)
        for offset, count in ((0, 8), (2, 8), (1, 7), (1, 9), (-1, 8), (1, 1 << 32)):
            self.assertRaises(ValueError, dispatch, memory, offset, count, data)
        self.assertRaises(ValueError, dispatch, memory, 1, 8, b"ANDROID?")
        self.assertRaises(ValueError, evidence, b"unreviewed", b"", b"")

    def test_strict_record(self):
        result = record("usb-receive")
        strict = record("strict-ota")
        self.assertEqual(result["payload_sha256"], strict["payload_sha256"])
        self.assertTrue(result["shared_data_pointer_slot"])
        for key in ("runtime_pointer_verified", "command_registration_verified",
                    "persistent_write_ruled_out", "native_boot_verified"):
            self.assertFalse(result[key])
        for cap in CAPS:
            for label, first in (("full", 0), ("short_first", 4096)):
                case = result["cases"][str(cap)][label]
                size = strict["payload_bytes"]
                self.assertEqual(case["dispatch_bytes"], size)
                self.assertEqual((case["requests"] - 1 - bool(first))*cap + first +
                                 case["final_bytes"], size)
