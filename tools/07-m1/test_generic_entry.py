# SPDX-License-Identifier: AGPL-3.0-only
import stat
import struct
import unittest

from modified_init import entries
from ram.package import archive
from target.generic_entry import SIZE, pack, recovery_link, unpack


def program():
    elf = bytearray(120)
    elf[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", elf, 18, 183)
    struct.pack_into("<Q", elf, 32, 64)
    struct.pack_into("<HH", elf, 54, 56, 1)
    struct.pack_into("<I", elf, 64, 1)
    return bytes(elf)


class GenericEntryTests(unittest.TestCase):
    def test_roundtrip(self):
        elf = program()
        image = pack(elf, 42)
        self.assertEqual(len(image), SIZE)
        ram = unpack(image, elf, 42)
        self.assertEqual(struct.unpack_from("<4I", image, 8), (0, len(ram), 42, 1584))
        for offset in (8, 40, 4096, SIZE-1):
            altered = bytearray(image)
            altered[offset] ^= 1
            self.assertRaises(ValueError, unpack, altered, elf, 42)

    def test_static_only(self):
        for offset, value in ((18, 0), (64, 2), (64, 3), (56, 0)):
            elf = bytearray(program())
            elf[offset] = value
            self.assertRaises(ValueError, pack, bytes(elf), 42)

    def test_no_mix(self):
        for options in (dict(overlay=True), dict(fixture=True), dict(modules=True), dict(reader_files={})):
            self.assertRaises(ValueError, archive, program(), generic=True, **options)

    def test_link_only(self):
        files = entries(recovery_link())
        self.assertTrue(stat.S_ISLNK(files[b"init"][0]))
        self.assertNotIn(b"system/bin/init", files)
