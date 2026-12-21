from io import BytesIO
import unittest

from inspect_delivery import inspect_stream


class MarkerTests(unittest.TestCase):
    def test_boundary_no_duplicate(self):
        marker = b"-----BEGIN PRIVATE KEY-----\r\n"
        for start in (1024 * 1024 - 50, 1024 * 1024 - 3, 1024 * 1024):
            data = b" " * start + marker + marker
            self.assertEqual(inspect_stream(BytesIO(data))[1], [start, start + len(marker)])

    def test_public_marker(self):
        self.assertFalse(inspect_stream(BytesIO(b"-----BEGIN PUBLIC KEY-----\n"))[1])
