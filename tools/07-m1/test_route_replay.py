# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest
from unittest.mock import patch

from builtin.check import digest
from target.route_replay import SIZE, PAGE, unpack


class RouteReplayTests(unittest.TestCase):
    def setUp(self):
        header = struct.pack("<8s9I", b"ANDROID!", 0, 4, 123, 1584, 0, 0, 0, 0, 4)
        self.image = (header.ljust(PAGE, b"\0")+b"data").ljust(SIZE, b"\0")
        self.session = dict(label="a"*32, image_sha256=digest(self.image))

    @patch("target.route_replay.decode", return_value=("legacy-lz4", b"raw"))
    def test_scoped_payload(self, decode):
        self.assertEqual(unpack(self.image, self.session, 123), b"raw")
        decode.assert_called_once_with(b"data")
        decode.return_value = ("gzip", b"raw")
        self.assertRaises(ValueError, unpack, self.image, self.session, 123)

    @patch("target.route_replay.decode")
    def test_reject_before_decode(self, decode):
        for edit in (dict(label="a"*31), dict(image_sha256="0"*64), dict(extra=True)):
            self.assertRaises(ValueError, unpack, self.image, dict(self.session, **edit), 123)
        for index in (8, 20, 40, PAGE-1, PAGE+4, SIZE-1):
            changed = bytearray(self.image)
            changed[index] ^= 1
            session = dict(self.session, image_sha256=digest(changed))
            self.assertRaises(ValueError, unpack, changed, session, 123)
        decode.assert_not_called()
