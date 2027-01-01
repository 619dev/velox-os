# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from vendor_lookup import before_chunks, check_direct_edges


class LookupTests(unittest.TestCase):
    def test_lookup_scope(self):
        data = record("vendor-placement")["sparse_lookup"]
        self.assertEqual(data["name_comparison"], "exact_utf16")
        self.assertEqual(data["blocked_before_chunks"], [
            "lookup_error", "null_block_io", "null_handle", "oversized_image", "zero_capacity"])
        self.assertIs(data["live_handle_verified"], False)
        self.assertIs(data["direct_erase_handler_before_chunks"], False)

    def test_direct_call_and_tail_branch(self):
        pc = 0x20698
        for target in (pc-8, 0x25560):
            for opcode in (0x14000000, 0x94000000):
                op = opcode | (((target-pc)//4) & 0x3ffffff)
                pe = bytes(pc) + op.to_bytes(4, "little")
                self.assertRaises(ValueError, check_direct_edges, pe, {pc}, target)
                check_direct_edges(pe, {pc}, target+4)

    def test_reject_unreviewed_indirect_calls(self):
        for op in (0xd61f0100, 0xd63f0100):
            pe = bytes(0x20698) + op.to_bytes(4, "little") + bytes.fromhex("c0035fd6")
            self.assertRaises(ValueError, before_chunks, pe, {})
