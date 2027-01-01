# SPDX-License-Identifier: AGPL-3.0-only
import base64
import json
import unittest
from unittest.mock import Mock, patch

import backup_compare as audit
from rehearse import record
from vendor_buffer import PREFIX
from vendor_drift import classify, compare


class DriftTests(unittest.TestCase):
    old = PREFIX + b"a"*(4096-len(PREFIX))

    def test_historical_tail_is_not_a_restore_source(self):
        new = self.old[:-1]+b"b"
        result = classify(self.old, new, new)
        self.assertEqual(result["status"], "unexplained_change")
        self.assertEqual((result["prefix_changes"], result["tail_changes"]), (0, 1))
        self.assertFalse(result["historical_rollback_allowed"] or result["matches_complete_read_model"]
                         or result["matches_empty_read_model"])
        self.assertEqual(classify(self.old, new, self.old),
                         dict(stable=False, historical_rollback_allowed=False))
        self.assertRaises(ValueError, classify, self.old, new[:-1], new)

    def test_only_model_compatibility(self):
        self.assertEqual(classify(self.old, self.old, self.old)["status"], "no_change")
        other = b"x"+self.old[1:]
        self.assertEqual(classify(other, self.old, self.old)["status"], "consistent_with_prefix_update")
        empty = PREFIX + bytes(4096-len(PREFIX))
        result = classify(self.old, empty, empty)
        self.assertTrue(result["matches_empty_read_model"])
        self.assertFalse(result["historical_rollback_allowed"])

    def test_private_samples(self):
        root = Mock(return_value=base64.b64encode(self.old).decode())
        before = ("/dev/block/sda1", "target", 4096, 8388608)
        check = Mock(return_value=before)
        with patch("vendor_drift.verified_backup", return_value=(self.old, dict(size=4096, capacity=8388608))), \
                patch("vendor_drift.session", return_value=(root, check)):
            self.assertNotIn("aaaa", json.dumps(compare(None)))
            self.assertEqual(root.call_count, 2)
            for call in root.call_args_list:
                self.assertIn("bs=4096 skip=1162 count=1", call.args[0])
                self.assertNotIn("of=", call.args[0])
            check.side_effect = [before, ("different", *before[1:])]
            self.assertRaises(ValueError, compare, None)

    def test_digest_label(self):
        value = "a"*64
        self.assertTrue(audit.matches(value+"  -", value, "-"))
        for raw in (value, value+"  - extra", value+"  /other", "bad -", value+" -\n"+value+" -"):
            self.assertRaises(ValueError, audit.matches, raw, value, "-")

    def test_separate_vendor_mismatch(self):
        parts = audit.boot_backup.PARTS
        nodes = {k: ("/dev/block/sda"+str(i+1), 4096) for i,k in enumerate(parts)}
        manifest = dict(images={k: dict(size=4096, sha256="a"*64) for k in parts})
        vendor = ("/dev/block/sdb1", "target", 4096, 8388608)

        def root(cmd):
            if cmd.startswith("grep -x PARTNAME="):
                return cmd.split()[2]
            if cmd.startswith("sha256sum "):
                return "a"*64+"  "+cmd.split()[1]
            self.assertIn("bs=4096 skip=1162 count=1", cmd)
            self.assertNotIn("of=", cmd)
            return "b"*64+"  -"

        with patch.object(audit.boot_backup, "read_manifest", return_value=manifest), \
                patch.object(audit.boot_backup, "rehearse", return_value=record("boot-backup")), \
                patch.object(audit.boot_backup, "inventory", return_value=nodes), \
                patch.object(audit, "verified_backup", return_value=(None, dict(size=4096, capacity=8388608,
                                                                             sha256="a"*64))), \
                patch.object(audit, "session", return_value=(root, lambda: vendor)):
            listing = "private device usb:1 transport_id:3"
            result = audit.compare(None, None, Mock(return_value=listing))
            self.assertTrue(all(result["boot_matches"].values()))
            self.assertFalse(result["vendor_block_matches"] or result["historical_rollback_allowed"])
            self.assertNotIn("private", json.dumps(result))
            self.assertRaises(ValueError, audit.compare, None, None, Mock(side_effect=[listing, listing+"4"]))
