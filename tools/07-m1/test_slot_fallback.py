import struct
import unittest

from rehearse import record
from slot_tables import SITES, check_index, targets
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

    def test_relative_tables(self):
        # Synthetic entries include duplicates and a halfword exceeding 255.
        for pc, ops, table, fmt, entries in (
                (0x12260, (0x71000d1f, 0x54001ee8, 0xf00003c9, 0x913f7929,
                           0x1000008a, 0x3868692b, 0x8b0b094a, 0xd61f0140),
                 0x8dfde, "<4B", [0, 2, 2, 255]),
                (0x5ee4, (0xf1005d5f, 0x54001de8, 0x9000044c, 0x911a118c,
                          0x10000089, 0x786a798b, 0x8b0b0929, 0xd61f0120),
                 0x8d684, "<24H", [0, 300] * 12)):
            image = bytearray(0x90000)
            struct.pack_into("<8I", image, pc-28, *ops)
            struct.pack_into(fmt, image, table, *entries)
            expected = {pc + 4 + 4*i for i in entries}
            self.assertEqual(targets(image, pc, *SITES[pc]), expected)
            for offset in (pc-27, pc-24, pc-20, pc-16, pc-12, pc-8, pc-4, pc):
                image[offset] ^= 1
                self.assertRaises(ValueError, targets, image, pc, *SITES[pc])
                image[offset] ^= 1
            self.assertRaises(ValueError, targets, image[:table+1], pc, *SITES[pc])

    def test_backward_origin_and_bitfield_bound(self):
        image = bytearray(0x9a000)
        struct.pack_into("<8I", image, 0x6bd50, 0x71001d1f, 0x54fffd48, 0xb000016c,
                         0x913a418c, 0x10fffced, 0x3868698e, 0x8b0e09ad, 0xd61f01a0)
        image[0x98e97] = 2
        self.assertEqual(targets(image, 0x6bd6c, *SITES[0x6bd6c]), {0x6bcfc, 0x6bd04})
        struct.pack_into("<I", image, 0x5f958, 0x53010b89)
        check_index(image, 0x5f970, *SITES[0x5f970], 9)
        self.assertRaises(ValueError, check_index, image, 0x5f970, *SITES[0x5f970], 8)
        image[0x5f959] ^= 4
        self.assertRaises(ValueError, check_index, image, 0x5f970, *SITES[0x5f970], 9)

    def test_walk_switch_no_fallthrough(self):
        image = bytes(0x1000) + struct.pack("<4I", 0xd61f0100, RET, RET, 0x17fffffd)
        self.assertEqual(walk(image, 0x1000, {}, tables={0x1000: {0x1008, 0x100c}}),
                         ({0x1000, 0x1008, 0x100c}, set()))

    def test_expanded_controls(self):
        report = record("slot-guard")["fallback"]
        for name, case in report["with_switches"].items():
            direct = report["direct_flow"][name]
            self.assertEqual(case["table_sites"], len(SITES))
            self.assertEqual(case["distinct_targets"], 132)
            self.assertEqual(case["additional_instructions"], 8450)
            self.assertEqual(case["unresolved_indirect_sites"], direct["unresolved_indirect_sites"]-16)
            for key in ("setter_sites", "mark_current_site", "boot_lun_query", "active_update_site"):
                self.assertEqual(case[key], direct[key])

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
