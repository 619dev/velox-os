# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import gpt_backup as backup
from test_installed_firmware import fixture


def synthetic(sector=4096):
    blocks = fixture(sector, ["boot_b"])
    return dict(sector=sector, last=65535, chunks={k[0]: bytes(v) for k, v in blocks.items()})


class GPTBackupTests(unittest.TestCase):
    def test_private_replay(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(backup, "ROOT", Path(tmp).resolve()):
            folder = backup.store({u: synthetic() for u in backup.UNITS})
            report = backup.replay(folder)
            self.assertTrue(report["local_replay_verified"])
            self.assertFalse(report["device_restore_verified"])
            self.assertNotIn("guid", json.dumps(report))
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            for path in folder.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            path = folder/"metadata.json"
            path.write_bytes(path.read_bytes()+b" ")
            self.assertRaises(ValueError, backup.replay, folder)

    def test_corrupt_or_misplaced(self):
        for size in (512, 4096):
            item = synthetic(size)
            self.assertIn("boot_b", backup.replay_unit(**item))
            for key in item["chunks"]:
                test = synthetic(size)
                blob = test["chunks"][key]
                test["chunks"][key] = bytes([blob[0]^1])+blob[1:]
                self.assertRaises(ValueError, backup.replay_unit, **test)
            item["chunks"][3] = item["chunks"].pop(2)
            self.assertRaises(ValueError, backup.replay_unit, **item)
        self.assertRaises(ValueError, backup.encode, {1: synthetic()})

    def test_no_save_on_drift(self):
        with patch("gpt_backup.endpoint"), patch("gpt_backup.sample", side_effect=[1, 2]), \
                patch("gpt_backup.store") as save:
            self.assertRaises(ValueError, backup.capture)
            save.assert_not_called()

class GPTCompareTests(unittest.TestCase):
    def test_recalculated_crc_and_slot_flags(self):
        from gpt_compare import compare_unit, exercise
        item = synthetic()
        with patch("gpt_compare.LUNS", {"boot_b": 4}):
            self.assertEqual(exercise({4: item})["simulated_changes_detected"], 4)
        self.assertEqual(compare_unit(4, item, synthetic()), {})

    def test_same_size_header_and_array_changes(self):
        from gpt_compare import compare_unit
        old = synthetic()
        for pos in (1, 65535):
            new = synthetic()
            new["chunks"][pos] = new["chunks"][pos][:-1]+b"x"
            self.assertRaises(ValueError, compare_unit, 4, old, new)
        new = synthetic()
        new["chunks"] = {k[0]:bytes(v) for k,v in fixture(4096, ["other"]).items()}
        self.assertRaises(ValueError, compare_unit, 4, old, new)
