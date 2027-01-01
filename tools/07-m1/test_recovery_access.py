# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from recovery_access import (LABELS, SUBJECTS, TARGETS, access, coverage, evidence,
                             labels, policy)
from rehearse import record


class RecoveryAccessTests(unittest.TestCase):
    def test_expand_attributes_and_exclude_audit_and_other_classes(self):
        membership = {i: {i} for i in (*SUBJECTS.values(), *TARGETS.values())}
        membership[1535].add(100)
        membership[3857].add(200)
        matrix = access([(100, 200, 12, 1, 2), (1535, 3857, 12, 1, 1 << 18),
                         (100, 200, 12, 2, 4), (100, 200, 6, 1, 4)], membership)
        self.assertEqual(matrix["shell"]["vendor_reserve_partition"], ["open", "read"])
        self.assertEqual(matrix["shell"]["boot_block_device"], [])
        self.assertEqual(matrix["recovery"]["vendor_reserve_partition"], [])

    def test_pinned_inputs(self):
        self.assertRaises(ValueError, policy, bytes(128))
        self.assertRaises(ValueError, evidence, bytes(4096))
        self.assertRaises(ValueError, labels, b"")

    def test_ota_must_cover_boot_and_detect_vendor_alternatives(self):
        profile = record("receipt")["partitions"]
        self.assertFalse(coverage(profile)["vendor_partition_target"])
        for name in ("oplusreserve1", "oplusreserve1_a", "oplusreserve1_b"):
            self.assertTrue(coverage(profile | {name: {}})["vendor_partition_target"])
        self.assertRaises(ValueError, coverage, profile | {"init_boot": {}})

    def test_packaged_policy_does_not_verify_restore(self):
        data = record("recovery-access")
        self.assertEqual(data["ota"], dict(targets=40, all_six_boot_targets=True,
                                           installed_init_boot_matches_ota=False,
                                           vendor_partition_target=False))
        self.assertEqual(data["prior_shell_uid"], 2000)
        self.assertEqual(data["prior_selinux"], "Enforcing")
        for key in ("live_domain_and_labels_verified", "device_restore_verified",
                    "independent_recovery_verified", "temporary_boot_verified"):
            self.assertIs(data[key], False)
        matrix = data["unconditional_block_allows"]
        for name, label in LABELS.items():
            part = name if name == "oplusreserve1" else name+"_b"
            self.assertEqual(data["packaged_labels"][part], label)
            self.assertEqual(matrix["shell"][label], [])
            self.assertEqual(matrix["recovery"][label], ["open", "read", "write"])
            self.assertEqual(matrix["fastbootd"][label],
                             [] if name == "oplusreserve1" else ["open", "read", "write"])
