# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import struct
import unittest

from init_envelope import PAGE, SIZE, SALT, extent, validate


def fixture():
    lab = bytearray(SIZE)
    struct.pack_into("<8s9I", lab, 0, b"ANDROID!", 0, 4, 0, 1584, 0, 0, 0, 0, 4)
    lab[PAGE:PAGE+4] = b"test"
    data = lab.copy()
    base = 2*PAGE
    struct.pack_into(">4sIIQQI11QII", data, base, b"AVB0", 1, 0, 0, 320, 0,
                     0, 0, 0, 0, 272, 0, 272, 0, 0, 272, 0, 0, 0)
    data[base+128:base+141] = b"avbtool 1.3.0"
    struct.pack_into(">QQQ32sIIII", data, base+256, 2, 192, base, b"sha256", 9, 32, 32, 0)
    data[base+388:base+461] = b"init_boot"+SALT+hashlib.sha256(SALT+lab[:base]).digest()
    struct.pack_into(">QQQQ13sx10s", data, base+464, 0, 48, 13, 10, b"velox.profile", b"waffle-lab")
    struct.pack_into(">4sIIQQQ", data, SIZE-64, b"AVBf", 1, 0, base, base, 576)
    return lab, data


class EnvelopeTests(unittest.TestCase):
    def test_payload(self):
        lab, data = fixture()
        self.assertEqual(validate(data, lab), 2*PAGE)
        for pos in (0, PAGE, PAGE+5, 2*PAGE-1, SIZE-1):
            lab[pos] ^= 1
            self.assertRaises(ValueError, validate, data, lab)
            lab[pos] ^= 1
        self.assertRaises(ValueError, extent, lab[:-1])
        struct.pack_into("<I", lab, 12, SIZE-PAGE)
        self.assertRaises(ValueError, extent, lab)

    def test_corrupt_metadata(self):
        lab, data = fixture()
        for pos in (0, 12, 28, 64, 112, 120, 128, 256, 272, 300, 388, 397, 429,
                    463, 464, 496, 510, 560, 577, -64, -52, -44, -36, -1):
            offset = 2*PAGE+pos if pos >= 0 else pos
            data[offset] ^= 1
            self.assertRaises(ValueError, validate, data, lab)
            data[offset] ^= 1
