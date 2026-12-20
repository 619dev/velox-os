"""Local protocol checks, no Android device or running VM."""

import io
import struct
import unittest
from unittest.mock import Mock
from relay import Phone


class Protocol(unittest.TestCase):
    def setUp(self):
        self.phone = Phone()
        self.phone.sock = Mock()

    def test_wrong_reply_sequence(self):
        self.phone.stream = io.BytesIO(struct.pack(">II", 2, 0))
        with self.assertRaises(ValueError):
            self.phone.rpc(0)

    def test_oversize(self):
        self.phone.stream = io.BytesIO(struct.pack(">II", 1, 754689))
        with self.assertRaises(ValueError):
            self.phone.rpc(5)

    def test_short(self):
        self.phone.stream = io.BytesIO(struct.pack(">II", 1, 2) + b"x")
        with self.assertRaises(EOFError):
            self.phone.rpc(3)

    def test_domains(self):
        for k, allowed in ((1, [2]), (2, [3]), (3, [4, 5])):
            self.phone.mode = k
            self.phone.armed = True
            for op in (2, 3, 4, 5, 255):
                if op not in allowed:
                    with self.assertRaises(ValueError):
                        self.phone.handle(op, b"")
        self.phone.sock.sendall.assert_not_called()

    def test_audio_denied(self):
        self.phone.mode = 1
        for data in (bytes(96000), (b"\x00\x10" * 24 + b"\x00\xf0" * 24) * 1000):
            with self.assertRaises(ValueError):
                self.phone.handle(2, data)
        self.phone.armed = True
        with self.assertRaises(ValueError):
            self.phone.handle(2, bytes(96000))
        self.phone.sock.sendall.assert_not_called()

    def test_after_close(self):
        self.phone.stream = io.BytesIO()
        self.phone.mode = 3
        self.phone.armed = True
        self.phone.detach()
        self.assertEqual(self.phone.handle(5, b""), b"")
        self.assertFalse(self.phone.armed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
