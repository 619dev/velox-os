# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from target.image_v4 import PAGE, arm64, decode, digest, encode, original_payload, split


def image():
    raw = bytearray(65536 + 4096 + 50)
    raw[:2] = b"MZ"
    struct.pack_into("<6Q4sI", raw, 8, 0, 73728, 10, 0, 0, 0, b"ARM\x64", 64)
    struct.pack_into("<4sHHIIIHHH", raw, 64, b"PE\0\0", 0xaa64, 2, 0, 0, 0, 160, 518, 0x20b)
    struct.pack_into("<II", raw, 144, 73728, 65536)
    struct.pack_into("<8sIIII", raw, 248, b".text", 4096, 65536, 4096, 65536)
    struct.pack_into("<8sIIII", raw, 288, b".data", 4096, 69632, 50, 69632)
    return bytes(raw)


def flip(data, offset):
    changed = bytearray(data)
    changed[offset] ^= 1
    return bytes(changed)


class SplitBoot(unittest.TestCase):
    def setUp(self):
        self.kernel = image()
        self.payload = encode(self.kernel, 123)
        self.head = self.payload[:PAGE]

    def test_memory_and_file_are_distinct(self):
        self.assertEqual(arm64(self.kernel), 73728)
        self.assertEqual(len(self.payload), PAGE + 73728)
        self.assertEqual(decode(self.payload, self.head, digest(self.kernel), len(self.payload)), self.kernel)

    def test_bad_arm64_or_efi(self):
        for at in (0, 8, 16, 24, 56, 60, 64, 68, 70, 84, 88, 144, 148, 248,
                   256, 260, 264, 268, 288, 296, 300, 304, 308):
            with self.subTest(at=at):
                self.assertRaises(ValueError, arm64, flip(self.kernel, at))
        for raw in (self.kernel[:64], self.kernel[:320], self.kernel[:-1], self.kernel + b"x"):
            self.assertRaises(ValueError, arm64, raw)

    def test_corruption_and_bounds(self):
        def check(raw, limit=len(self.payload)):
            return decode(raw, self.head, digest(self.kernel), limit)
        for at in (0, 8, 12, 16, 20, 24, 40, 44, 1580, 1584, PAGE+1000, -1):
            self.assertRaises(ValueError, check, flip(self.payload, at))
        self.assertRaises(ValueError, check, self.payload, len(self.payload)-1)
        self.assertRaises(ValueError, check, self.payload[:-1])
        self.assertRaises(ValueError, check, self.payload + bytes(PAGE), len(self.payload)+PAGE)

    def test_original_boundary(self):
        n = len(self.payload)
        footer = struct.pack(">4sIIQQQ28x", b"AVBf", 1, 0, n, n, 256)
        raw = self.payload + b"AVB0" + bytes(252) + footer
        self.assertEqual(original_payload(raw), (123, n, 73728))
        for at in (n-1, n, -64, -52, -44, -36):
            self.assertRaises(ValueError, original_payload, flip(raw, at))

    def test_fragment_table(self):
        vendor = bytearray(PAGE * 5)
        struct.pack_into("<8s5I", vendor, 0, b"VNDRBOOT", 4, PAGE, 0, 0, 3)
        struct.pack_into("<IIQIIII", vendor, 2096, 2128, 1, 0, 108, 1, 108, 4)
        vendor[PAGE:PAGE+3] = b"abc"
        table = 3 * PAGE
        struct.pack_into("<III", vendor, table, 3, 0, 1)
        vendor[4*PAGE:4*PAGE+4] = b"x=1\n"
        init = bytearray(2 * PAGE)
        struct.pack_into("<8s9I", init, 0, b"ANDROID!", 0, 2, 123, 1584, 0, 0, 0, 0, 4)
        init[PAGE:PAGE+2] = b"de"
        self.assertEqual(split(vendor, init)[0], b"abcde")
        for at in (0, 4, 8, 12, 44, 107):
            self.assertRaises(ValueError, split, flip(vendor, table+at), init)
        self.assertRaises(ValueError, split, vendor, flip(init, 44))
