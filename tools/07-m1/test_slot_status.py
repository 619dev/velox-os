import struct
import unittest

from rehearse import record
from slot_status import FAILURES, cleanup_paths, evidence, failure_target


class StatusTests(unittest.TestCase):
    def test_status_width_and_warning(self):
        instructions = {"read": 0xb7f82320, "entries_crc": 0xb5000d80,
                        "header_crc": 0xb5000b40, "write": 0xb7f80d60, "flush": 0xb7f816a0}
        for name, (pc, target) in FAILURES.items():
            op = instructions[name]
            self.assertEqual(failure_target(pc, op, 0), pc+4)
            for value in (1, 1 << 32, (1 << 63)-1):
                self.assertEqual(failure_target(pc, op, value),
                                 target if name.endswith("_crc") else pc+4)
            for value in (1 << 63, (1 << 64)-1):
                self.assertEqual(failure_target(pc, op, value), target)
            for mask in (1, 1 << 24, 1 << 31):
                self.assertRaises(ValueError, failure_target, pc, op ^ mask, 1)
        for bad in (True, -1, 1 << 64):
            self.assertRaises(ValueError, failure_target, 0x14548, 0xb7f80d60, bad)

    def test_cleanup_requires_both_edges(self):
        image = bytearray(0x14900)
        # One logging choice skips a direct call, the other must return.
        struct.pack_into("<II", image, 0x14738, 0x54000040,
                         0x94000000 | (((0x14fc-0x1473c)//4) & 0x3ffffff))
        self.assertEqual(cleanup_paths(image, 0x14738), {0x14738, 0x1473c})
        for op in (0xd65f03c0, 0xd63f0100, 0x14000000, 0x17ffffff,
                   0x54000000, 0x14000002, 0x94000001):
            struct.pack_into("<I", image, 0x1473c, op)
            self.assertRaises(ValueError, cleanup_paths, image, 0x14738)

    def test_flush_can_join_earlier_cleanup(self):
        image = bytearray(0x14900)
        struct.pack_into("<I", image, 0x1473c, 0x72001c1f)
        struct.pack_into("<I", image, 0x148ec, 0x14000000 | (((0x1473c-0x148ec)//4) & 0x3ffffff))
        self.assertEqual(cleanup_paths(image, 0x148ec), {0x148ec, 0x1473c})
        struct.pack_into("<I", image, 0x1473c, 0x14000000 | ((0x148ec-0x1473c)//4))
        self.assertRaises(ValueError, cleanup_paths, image, 0x148ec)
        self.assertRaises(ValueError, evidence, image)

    def test_record_separates_continuation_from_media_success(self):
        status = record("slot-guard")["ufs_media"]["error_propagation"]
        self.assertEqual(status["error_conditions"],
                         dict(read="bit63", write="bit63", flush="bit63",
                              entries_crc="nonzero", header_crc="nonzero"))
        self.assertEqual(status["clear_unbootable"], dict(result=0, next_call="0x25bf8"))
        self.assertEqual(status["find_bootable_slot"], dict(result=0, next_call="0x32d80"))
        self.assertTrue(status["assumes_helpers_return"] and status["assumes_stack_checks_pass"])
        self.assertFalse(status["media_success_verified"] or status["physical_continuation_observed"])
