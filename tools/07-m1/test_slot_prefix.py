import struct
import unittest

from rehearse import record
from slot_fallback import walk
from slot_prefix import cases, evidence


class PrefixTests(unittest.TestCase):
    def test_cut_does_not_hide_parallel_branch(self):
        # CBZ to the second call, two BLs, RET, two helpers.
        pe = bytes(0x1000) + struct.pack("<6I", 0xb4000040, 0x94000003, 0x94000003,
                                         0xd65f03c0, 0xd65f03c0, 0xd65f03c0)
        seen, _ = walk(pe, 0x1000, {}, stops={0x1004})
        self.assertEqual(seen, {0x1000, 0x1004, 0x1008, 0x100c, 0x1014})
        self.assertIn(0x1010, walk(pe, 0x1000, {})[0])

    def test_controls_independent_and_fail_closed(self):
        self.assertEqual(list(cases(251, 119).values()),
                         [{}, {0x137c0: True}, {0x137e8: True}, {0x137f4: True}])
        for a, b in ((251, 115), (187, 119), (64, 119)):
            self.assertRaises(ValueError, cases, a, b)
        self.assertRaises(ValueError, evidence, bytes(278528))

    def test_reviewed_paths(self):
        data = record("slot-prefix")
        self.assertFalse(data["persistent_write_ruled_out"] or data["runtime_tables_verified"]
                         or data["native_boot_verified"] or data["indirect_targets_verified"])
        self.assertEqual(set(data["paths"]), {"after_snapshot", "getvar", "download", "boot"})
        for key, paths in data["paths"].items():
            self.assertEqual(paths.keys(), cases(251, 119).keys())
            for label, path in paths.items():
                self.assertGreater(path["unresolved_indirect_sites"], 0)
                self.assertEqual(path["scan"], key != "download")
                for field in ("initialize_a_store", "initialize_a_update", "updater"):
                    self.assertEqual(path[field], key != "download" and label == "unconstrained")
