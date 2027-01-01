# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic newc inputs only."""
import unittest

from recovery_image import CERTS, assemble, contents, entries


def member(name, data, mode=0o100644):
    values = (1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
    head = b"070701" + b"".join(b"%08x" % i for i in values) + name + b"\0"
    return head + bytes(-len(head) % 4) + data + bytes(-len(data) % 4)


class RecoveryTests(unittest.TestCase):
    first = member(b"system/bin/recovery", b"app", 0o100755)
    last = member(b"system/bin/update_engine_sideload", b"ota", 0o100755) + member(b"TRAILER!!!", b"", 0)

    def test_preserve_other_entries(self):
        for size in range(1, 9):
            source = self.first + member(CERTS, b"original") + self.last
            image = assemble(source, bytes(size))
            self.assertEqual(len(image) % 512, 0)
            self.assertEqual(dict(contents(image)), {**dict(contents(source)), CERTS: bytes(size)})
            self.assertEqual(entries(image)[b"system/bin/recovery"], entries(source)[b"system/bin/recovery"])

    def test_no_ambiguous_input(self):
        single = member(CERTS, b"one")
        for middle in [b"", single*2, member(CERTS, b"one", 0o100666), single]:
            with self.subTest(length=len(middle)), self.assertRaises(ValueError):
                assemble(self.first + middle + self.last, b"one")
