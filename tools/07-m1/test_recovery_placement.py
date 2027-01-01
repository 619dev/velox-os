# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import shutil
import struct
import unittest

from controller.ramdisk_scope import entries
from ram.package import archive
from target.placement import DT_GAP
from target.recovery_placement import geometry, overlay, PAGE, SIZE, review, service, variant, compress, decode, word, aligned


class RecoveryPlacementTests(unittest.TestCase):
    args = (17275870, 20193186, 7115207, 1346, 36306944, 924349)
    span = (0x80000, 0x5600000)

    def test_raw_recovery_and_generic_padding(self):
        plan = geometry(*self.args, self.span)
        self.assertEqual(plan["combined_bytes"], 44587904)
        self.assertEqual(plan["initrd_bytes"], 44589250)
        self.assertEqual(plan["kernel_headroom_bytes"], 6651904)
        self.assertEqual(plan["ramdisk_headroom_bytes"], 3902)
        self.assertEqual(plan["ramdisk_offset"]-plan["dtb_offset"], DT_GAP)
        self.assertEqual(plan["initrd_bytes"]+plan["ramdisk_offset"]+3902, self.span[1])

    def test_same_page_and_crossing(self):
        plan = geometry(*self.args, self.span)
        for delta in (1, 3641, 3642):
            args = list(self.args)
            args[2] += delta
            changed = geometry(*args, self.span)
            self.assertEqual(plan["ramdisk_offset"]-changed["ramdisk_offset"], PAGE if delta > 3641 else 0)

    def test_oversize_or_empty(self):
        for index, value in ((0, 0), (1, 1 << 32), (2, SIZE-2*PAGE), (3, 5249),
                             (4, self.span[1]), (5, DT_GAP+1)):
            args = list(self.args)
            args[index] = value
            self.assertRaises(ValueError, geometry, *args, self.span)
        self.assertRaises(ValueError, review, bytes(0x10000))

    def test_lab_list_is_only_addition(self):
        raw = gzip.decompress(archive(b"init", generic=True))
        listing = b"example.ko\n"
        merged = overlay(raw, listing)
        expected = dict(entries(raw))
        expected[service.MODULES] = listing
        self.assertEqual(dict(entries(merged)), expected)
        self.assertRaises(ValueError, overlay, merged, listing)


    @unittest.skipUnless(shutil.which("lz4"), "needs LZ4 lab tools")
    def test_overlay_keeps_page_count(self):
        raw = gzip.decompress(archive(bytes(SIZE+8192), generic=True))
        vendor = overlay(gzip.decompress(archive(b"vendor", generic=True)),
                         b"example.ko\ngunyah_qcom.ko\n")
        original = compress(raw[:SIZE])+compress(raw[SIZE:])[4:]
        image = (bytes(12)+struct.pack("<I", len(original))).ljust(PAGE, b"\0")+original
        result = variant(image.ljust(SIZE, b"\0"), raw, vendor)
        self.assertEqual(len(result), SIZE)
        length = word(result, 12)
        self.assertEqual(aligned(length), aligned(len(original)))
        files = dict(entries(decode(result[PAGE:PAGE+length])[1]))
        self.assertEqual(files[service.MODULES].split(), [b"example.ko"])
        self.assertEqual(files[b"init"], bytes(SIZE+8192))
        wrong = image[:12]+struct.pack("<I", len(original)+PAGE)+image[16:]
        self.assertRaises(ValueError, variant, wrong, raw, vendor)
