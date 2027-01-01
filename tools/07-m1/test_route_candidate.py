# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import unittest

from modified_init import entries
from ram.package import archive
from target.route_candidate import EXTRA, ONLY, SHARED, corrupt, pins


class RouteCandidateTests(unittest.TestCase):
    def setUp(self):
        self.row = (0o100755, 42, bytes(32))
        self.generic = {b"init": (0o100750, 23, bytes(range(32)))}
        self.recovery = dict.fromkeys(ONLY + SHARED, self.row)

    def test_exclusive_then_shared_then_original(self):
        header = pins(dict.fromkeys(SHARED), self.recovery, self.generic)
        self.assertEqual(header.splitlines()[0], "#define RECOVERY_ONLY 7")
        self.assertEqual(len(header.splitlines()), 11)
        self.assertIn('"/orig", 0100750, 23, {0,1,2,3,', header.splitlines()[-1])
        for path, line in zip(ONLY + SHARED, header.splitlines()[1:]):
            self.assertIn('"/'+path.decode()+'"', line)

    def test_dedicated_recovery_pins(self):
        files = {**self.recovery, **dict.fromkeys(EXTRA, self.row)}
        header = pins({}, files, self.generic, EXTRA)
        self.assertEqual(len(header.splitlines()), 13)
        for path in EXTRA:
            self.assertIn('"/' + path.decode() + '"', header)
            missing = files.copy()
            del missing[path]
            self.assertRaises(ValueError, pins, {}, missing, self.generic, EXTRA)

    def test_collision_and_missing(self):
        for key in ONLY + (b"orig",):
            self.assertRaises(ValueError, pins, {key: self.row}, self.recovery, self.generic)
        for key in ONLY + SHARED:
            other = self.recovery.copy()
            del other[key]
            self.assertRaises(ValueError, pins, {}, other, self.generic)
            self.assertRaises(ValueError, pins, {}, self.recovery, dict(self.generic) | {key: self.row})
        self.assertRaises(ValueError, pins, {}, self.recovery, {b"init": (0o120750, 1, bytes(32))})

    def test_same_size_corruption(self):
        raw = gzip.decompress(archive(b"original-program", generic=True))
        changed = corrupt(raw, b"init")
        before, after = entries(raw), entries(changed)
        self.assertEqual(sum(x != y for x, y in zip(raw, changed)), 1)
        self.assertEqual(before[b"init"][:2], after[b"init"][:2])
        self.assertNotEqual(before.pop(b"init"), after.pop(b"init"))
        self.assertEqual(before, after)
