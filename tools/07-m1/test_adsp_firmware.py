# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from adsp_firmware import entry, verify
from rehearse import record


def sample(addr=128, length=4):
    head = bytearray(148)
    head[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HHIII", head, 16, 2, 1, 1, 128, 52)
    struct.pack_into("<HHH", head, 40, 52, 32, 3)
    struct.pack_into("<8I", head, 52, 0, 0, 0, 0, 148, 0, 0x7000000, 0)
    struct.pack_into("<8I", head, 84, 1, 148, 0, addr, length, 4, 0, 0)
    struct.pack_into("<8I", head, 116, 0, 152, 0, 0, 1, 1, 0x2000000, 0)
    return dict(b00=bytes(head), b01=b"test", b02=b"x", mdt=bytes(head)+b"x")


class Firmware(unittest.TestCase):
    def test_exact_fit_and_zero_fill(self):
        self.assertEqual(verify(sample(), (128, 4), 3, 1)["end_margin_bytes"], 0)
        group = sample(length=0)
        del group["b01"]
        self.assertEqual(verify(group, (128, 4), 3, 1)["file_segments"], 0)

    def test_reject(self):
        for group in (sample(addr=127), sample(addr=129), sample(length=5),
                      dict(sample(), b01=b""), dict(sample(), mdt=b"x"), dict(sample(), b03=b"x")):
            self.assertRaises(ValueError, verify, group, (128, 4), 3, 1)
        for key in sample():
            group = sample()
            del group[key]
            self.assertRaises(ValueError, verify, group, (128, 4), 3, 1)

    def test_name_checksum(self):
        pair = bytearray(64)
        pair[0], pair[11] = 65, 15
        pair[1:11] = "image".encode("utf-16le")
        self.assertEqual(entry(pair)[0], "image")
        pair[32] = 1
        self.assertRaises(ValueError, entry, pair)

    def test_record(self):
        report = record("adsp-firmware")
        self.assertEqual(report["files"], 60)
        self.assertFalse(report["firmware_authentication_verified"])
        self.assertFalse(report["adsp_started"])
        self.assertFalse(report["native_boot_verified"])
        self.assertEqual(report["images"]["adsp"]["end_margin_bytes"], 0)
        self.assertEqual(report["images"]["adsp_dtb"]["end_margin_bytes"], 467404)
