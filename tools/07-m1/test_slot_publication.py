# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from slot_publication import compare, evidence, values
from temporary_risk import compatible_flags


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.attrs = record("installed-firmware")["gpt"]["attribute_bytes"]
        self.base = record("recovery-entry")
        self.queries = record("firmware-vars")

    def test_all_bytes_against_existing_constraints(self):
        for byte in range(256):
            success, failed, retry = values(byte)
            flags = {"slot-successful:b": success, "slot-unbootable:b": failed,
                     "slot-retry-count:b": retry}
            self.assertEqual(compatible_flags(flags, "b"), list(range(byte & 248, (byte & 248)+8)))
        for bad in (-1, True, 256, None):
            self.assertRaises(ValueError, values, bad)

    def test_cannot_replace_b_retry_with_default(self):
        for wrong in (7, None, "6", 6.0):
            queries = self.queries | {"variables": self.queries["variables"] | {"slot-retry-count:b": wrong}}
            self.assertRaises(ValueError, compare, self.attrs, self.base, queries)

    def test_missing_or_conflicting_samples(self):
        for invalid in (self.queries | {"query_rounds": 1}, self.queries | {"variables": {}}):
            self.assertRaises(ValueError, compare, self.attrs, self.base, invalid)
        self.assertRaises(ValueError, compare, self.attrs, self.base | {"slot-retry-count:b": 7}, self.queries)
        self.assertRaises(ValueError, evidence, bytes(278528))

    def test_reviewed_results(self):
        data = record("slot-publication")
        sample = compare(self.attrs, self.base, self.queries)
        self.assertEqual(data["observations"], sample)
        self.assertEqual(sample["matches"], 6)
        self.assertEqual(sample["differs_from_default"], ["slot-successful:a", "slot-unbootable:a",
                                                         "slot-successful:b", "slot-retry-count:b"])
        self.assertFalse(sample["simultaneous_samples"])
        self.assertTrue(data["empty_table_allows_cached_defaults"])
        for key in ("empty_table_and_cache_publish_fields", "runtime_source_verified",
                    "persistent_write_ruled_out", "native_boot_verified"):
            self.assertFalse(data[key])
