import unittest

from h1_series import fingerprint, verify_series
from rehearse import record


class SeriesTests(unittest.TestCase):
    def setUp(self):
        self.first = record("h1-01")
        self.second = self.first | {"session": dict(number=2, id="a"*32,
                                                    previous_sha256=fingerprint(self.first))}
        self.third = self.first | {"session": dict(number=3, id="b"*32,
                                                   previous_sha256=fingerprint(self.second))}

    def test_distinct_sessions_can_have_equal_sampling_counts(self):
        visits = [self.first, self.second, self.third]
        for n in range(1, 4):
            self.assertEqual(verify_series(visits[:n]), n)

    def test_reject_gaps_reordering_and_duplicates(self):
        a, b, c = self.first, self.second, self.third
        for visits in ([], [a, a], [b], [a, c], [a, c, b], [a, b, b], [a, b, c, c]):
            self.assertRaises(ValueError, verify_series, visits)
        for change in (dict(id="a"*32), dict(id=""), dict(number=3.0), dict(previous_sha256="0"*64)):
            bad = c | {"session": c["session"] | change}
            self.assertRaises(ValueError, verify_series, [a, b, bad])

    def test_recheck_underlying_evidence_and_predecessor(self):
        for field, change in (("owner", dict(data_spot_check=False)),
                              ("android_return", dict(slot="a")),
                              ("fastboot", dict(query_rounds=1))):
            bad = self.second | {field: self.second[field] | change}
            self.assertRaises(ValueError, verify_series, [self.first, bad])
        edited = self.second | {"fastboot": self.second["fastboot"] | {"absent_samples": 200}}
        self.assertRaises(ValueError, verify_series, [self.first, edited, self.third])

    def test_link_session(self):
        from h1_series import link_visit
        self.assertEqual(link_visit([self.first], self.first, "a"*32), self.second)
        self.assertRaises(ValueError, link_visit, [self.first], self.second, "a"*32)
        self.assertRaises(ValueError, link_visit, [self.first, self.second], self.first, "a"*32)

    def test_witnessed_pair(self):
        self.assertEqual(verify_series([record("h1-01"), record("h1-02")]), 2)

    def test_witnessed_three_returns(self):
        visits = [record(f"h1-{i:02}") for i in (1, 2, 3)]
        self.assertEqual(verify_series(visits), 3)
        self.assertTrue(all(not v["temporary_boot_attempted"] for v in visits))
