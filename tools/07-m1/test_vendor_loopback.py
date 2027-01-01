# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from rehearse import record
from test_fastboot_loopback import Peer, packet
from vendor_loopback import exchange, fixture


class VendorLoopbackTests(unittest.TestCase):
    def test_sparse_layout(self):
        data = fixture()
        self.assertEqual(struct.unpack_from("<I4H4I", data),
                         (0xed26ff3a, 1, 0, 28, 12, 4096, 1163, 2, 0))
        self.assertEqual(struct.unpack_from("<HHII", data, 28), (0xcac3, 0, 1162, 12))
        self.assertEqual(struct.unpack_from("<HHII", data, 40), (0xcac1, 0, 1, 4108))
        self.assertEqual(data[52:], bytes(range(256))*16)

    def test_reject_erase_retarget_and_corruption(self):
        start = b"FB01" + packet(b"download:00001034")
        payload = packet(fixture())
        write = packet(b"flash:oplusreserve1")
        erase = packet(b"erase:oplusreserve1")
        for wire in (b"FB01"+erase, start+payload+erase, start+payload+packet(b"flash:boot_b"),
                     start+payload+write+write, start+payload[:-1]+b"x"+write,
                     start+payload+write+packet(b"reboot")):
            self.assertRaises(ValueError, exchange, Peer(wire), "none")
        self.assertRaises(ValueError, exchange, Peer(start+payload+write), "download")
        peer = Peer(start+packet(fixture()[:20])+packet(fixture()[20:])+write)
        self.assertEqual(exchange(peer, "none"), ["download:00001034", "flash:oplusreserve1"])

    def test_sdk_results(self):
        report = record("vendor-loopback")
        self.assertEqual(report["synthetic_bytes"], len(fixture()))
        self.assertFalse(report["device_restore_verified"] or report["firmware_erase_excluded"])
        for label in ("missing", "negative"):
            for failure in ("none", "download", "flash"):
                self.assertEqual(report["simulations"][label][failure],
                                 dict(sparse_bytes_unchanged=True, erase_requested=False,
                                      flash_requested=failure != "download", queries=4))
