# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from rehearse import record
from target import dispatch
from test_image_v4 import image


class Dispatch(unittest.TestCase):
    def test_individual_instruction_changes(self):
        pe = bytearray(0x9000)
        for pc, words in dispatch.SITES.items():
            struct.pack_into(f"<{len(words)}I", pe, pc, *words)
        dispatch.review(pe)
        for pc, words in dispatch.SITES.items():
            for offset in range(pc, pc+4*len(words), 4):
                pe[offset] ^= 1
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    dispatch.review(pe)
                pe[offset] ^= 1

    def test_stack_and_call(self):
        stub = dispatch.stub(0xa8000000, 0xb6ab9000)
        self.assertEqual(struct.unpack_from("<Q", stub, 128+184), (0xa8000000,))
        self.assertEqual(struct.unpack_from("<Q", stub, 128+208), (0xb6ab9000,))
        self.assertEqual(struct.unpack_from("<8I", stub, 56),
                         (0x34000048, 0xd4200000, 0xf9406be0, 0xaa1f03e1, 0xaa1f03e2,
                          0xaa1f03e3, 0xd63f0280, 0xd4200000))

    def test_image_branch(self):
        raw = bytearray(image())
        struct.pack_into("<II", raw, 0, 0xfa405a4d, 0x14003fff)
        struct.pack_into("<I", raw, 284, 0x20000000)
        base = 2 << 20
        end = base+73728
        self.assertEqual(dispatch.entry(raw, base, end)["branch_offset"], 65536)
        for at, value in ((0, 0x5a4d), (4, 0x94003fff), (4, 0x17ffffff),
                          (4, 0x14003ffe), (4, 0x140043ff), (284, 0)):
            bad = bytearray(raw)
            struct.pack_into("<I", bad, at, value)
            with self.subTest(at=at, value=value), self.assertRaises(ValueError):
                dispatch.entry(bad, base, end)
        for k, d in ((base, end-8), (base+8, end+8), (base, end+1)):
            self.assertRaises(ValueError, dispatch.entry, raw, k, d)

    def test_no_device_claim(self):
        data = record("dispatch")
        self.assertEqual(data["checked_words"], sum(map(len, dispatch.SITES.values())))
        self.assertEqual(set(data["images"]), {"stock", "strict", "panel"})
        self.assertFalse(data["native_boot_verified"] or data["flash_ready"])
        self.assertEqual(len({item["runtime_bytes"]+item["headroom_bytes"]
                              for item in data["images"].values()}), 1)
