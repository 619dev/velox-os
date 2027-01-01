# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from copy import deepcopy

from target.slot_identity import select


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.observed = dict(slot="b", reported_project=22825, reported_base=2, reported_overlay=11)
        self.a, self.b = [None]*12, [None]*24
        self.b[11] = [[557, 131072, 577, 131072], [8, 0], [22825], [40, 25, 32, 33]]
        self.a[5] = deepcopy(self.b[11])
        self.a[11] = self.a[5][:2] + [[22877], [24, 16]]

    def test_map(self):
        self.assertEqual(select(self.a, self.b, self.observed),
                         dict(reported_base=2, reported_overlay=5, reported_project=22825))

    def test_different_field(self):
        for i in range(4):
            a = deepcopy(self.a)
            a[5][i][-1] += 1
            self.assertRaises(ValueError, select, a, self.b, self.observed)

    def test_ambiguous_or_reordered(self):
        for slot in (self.a, self.b):
            slot[3] = slot[5 if slot is self.a else 11]
            self.assertRaises(ValueError, select, self.a, self.b, self.observed)
            slot[3] = None
        self.a[5], self.a[11] = self.a[11], self.a[5]
        self.assertRaises(ValueError, select, self.a, self.b, self.observed)

    def test_changed_observation(self):
        for change in (dict(slot="a"), dict(reported_project=22877), dict(reported_overlay=5)):
            self.assertRaises(ValueError, select, self.a, self.b, dict(self.observed, **change))
