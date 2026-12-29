import struct
import unittest

from rehearse import record
from slot_fallback import branch_target, decisions, review, walk


RET = 0xd65f03c0


def graph(*ops, choices=None):
    image = bytes(0x1000) + struct.pack("<%dI" % len(ops), *ops)
    return walk(image, 0x1000, choices or {})


class FallbackTests(unittest.TestCase):
    def test_signed_branch(self):
        for width, shift in ((14, 5), (19, 5), (26, 0)):
            sign = 1 << (width - 1)
            for delta in (-sign, -1, 0, 1, sign-1):
                op = (delta & (2*sign-1)) << shift
                self.assertEqual(branch_target(0x8000, op, width, shift), 0x8000 + delta*4)

    def test_calls_returns_and_indirect_edges(self):
        self.assertEqual(graph(0x94000002, RET, RET), ({0x1000, 0x1004, 0x1008}, set()))
        self.assertEqual(graph(0x14000002, RET, RET), ({0x1000, 0x1008}, set()))
        self.assertEqual(graph(0xd63f0100, RET), ({0x1000, 0x1004}, {0x1000}))
        self.assertEqual(graph(0xd61f0100, RET), ({0x1000}, {0x1000}))
        self.assertEqual(graph(0x14000000), ({0x1000}, set()))
        self.assertRaises(ValueError, graph, 0x17ffffff)

    def test_conditional_paths(self):
        for op in (0x54000040, 0x34000040, 0xb5000040, 0x36000040, 0x37000040):
            self.assertEqual(graph(op, RET, RET)[0], {0x1000, 0x1004, 0x1008})
            for take, target in ((True, 0x1008), (False, 0x1004)):
                self.assertEqual(graph(op, RET, RET, choices={0x1000: take})[0], {0x1000, target})

    def test_both_alternate_checks(self):
        for value in range(256):
            eligible = 64 <= value < 128
            paths = decisions(value, value)
            self.assertEqual(paths[0x16ab8], not eligible)
            self.assertEqual(paths[0x16e58], eligible)
            self.assertFalse(paths[0x16e50])
            self.assertEqual(paths[0x1739c] or paths[0x173a0], not eligible)
        for bad in (-1, 256, True):
            self.assertRaises(ValueError, decisions, bad, 0)
        self.assertRaises(ValueError, review, bytes(500000))

    def test_record_and_controls(self):
        report = record("slot-guard")["fallback"]
        cases = report["direct_flow"]
        current = cases["recorded"]
        self.assertEqual(current["setter_sites"], 0)
        self.assertTrue(current["active_update_site"] and current["boot_lun_query"])
        self.assertFalse(current["mark_current_site"])
        self.assertGreater(current["unresolved_indirect_sites"], 0)
        self.assertEqual(cases["a_eligible"]["setter_sites"], 2)
        self.assertTrue(cases["b_unsuccessful"]["mark_current_site"])
        self.assertFalse(report["indirect_targets_verified"] or report["persistent_write_ruled_out"]
                         or report["independent_recovery_verified"])
