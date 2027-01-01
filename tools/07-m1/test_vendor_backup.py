# SPDX-License-Identifier: AGPL-3.0-only
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import vendor_backup as backup
from vendor_buffer import PREFIX


class VendorBackupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        root = patch.object(backup, "ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)
        self.data = PREFIX + bytes([0x55])*(4096-len(PREFIX))
        self.geometry = ("/dev/block/sda1", "test", 4096, 8388608)

    def capture(self, data, digest, after):
        read = Mock(side_effect=[base64.encodebytes(data).decode(), digest+"  -"])
        check = Mock(side_effect=[self.geometry, after])
        with patch.object(backup, "session", return_value=(read, check)):
            folder = backup.capture()
        self.assertEqual(read.call_count, 2)
        for call, suffix in zip(read.call_args_list, ("base64", "sha256sum")):
            cmd = call.args[0]
            self.assertIn("dd if=/dev/block/sda1 bs=4096 skip=1162 count=1 ", cmd)
            self.assertNotIn("of=", cmd)
            self.assertTrue(cmd.endswith("| "+suffix))
        return folder

    def test_verified_capture(self):
        folder = self.capture(self.data, hashlib.sha256(self.data).hexdigest(), self.geometry)
        self.assertEqual(backup.load(folder), self.data)
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        for item in folder.iterdir():
            self.assertEqual(item.stat().st_mode & 0o777, 0o600)
        with patch.object(backup, "session", side_effect=AssertionError("unexpected device access")):
            result = backup.rehearse(folder)
        self.assertTrue(result["local_restore_verified"])
        self.assertEqual(result["modeled_change"], dict(empty=True, partial=True, full=False))
        self.assertFalse(result["device_restore_verified"] or result["persistent_write_ruled_out"])
        self.assertEqual(backup.load(folder), self.data)
        self.assertEqual(sorted(p.name for p in folder.iterdir()), ["candidate.bin", "manifest.json"])

    def test_reject_zero_offset_and_skipped_block_damage(self):
        folder = backup.store(self.data, self.geometry[-1])
        with patch.object(backup, "placement", return_value=0):
            self.assertRaises(ValueError, backup.rehearse, folder)
        def corrupt(fd):
            backup.os.pwrite(fd, bytes(1), 0)
        with patch.object(backup.os, "fsync", side_effect=corrupt):
            self.assertRaises(ValueError, backup.rehearse, folder)
        self.assertEqual(backup.load(folder), self.data)

    def test_failed_transfer_leaves_no_backup(self):
        for data in (self.data[:-1], self.data+b"x"):
            self.assertRaises(ValueError, self.capture, data, hashlib.sha256(data).hexdigest(), self.geometry)
        self.assertRaises(ValueError, self.capture, self.data, "0"*64, self.geometry)
        self.assertRaises(ValueError, self.capture, self.data, hashlib.sha256(self.data).hexdigest(),
                          ("/dev/block/sda2", *self.geometry[1:]))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_reject_corruption_and_wrong_scope(self):
        folder = backup.store(self.data, self.geometry[-1])
        manifest = folder / "manifest.json"
        original = json.loads(manifest.read_bytes())
        for key, value in (("partition", "boot_b"), ("block", 9022), ("slot", "a"),
                           ("size", 512), ("capacity", 4096), ("build", "other")):
            manifest.write_text(json.dumps(original | {key: value}))
            self.assertRaises(ValueError, backup.rehearse, folder)
        manifest.write_text(json.dumps(original))
        (folder / "candidate.bin").write_bytes(bytes(4096))
        self.assertRaises(ValueError, backup.rehearse, folder)

    def test_private_files_and_links(self):
        folder = backup.store(bytes(512), 1048576)
        self.assertTrue(backup.rehearse(folder)["modeled_change"]["full"])
        block = folder / "candidate.bin"
        block.chmod(0o644)
        self.assertRaises(ValueError, backup.load, folder)
        block.chmod(0o600)
        other = self.root / "other"
        block.rename(other)
        block.symlink_to(other)
        self.assertRaises(ValueError, backup.load, folder)

    def test_scratch_failure_preserves_backup(self):
        folder = backup.store(self.data, self.geometry[-1])
        with patch.object(backup.os, "fsync", side_effect=OSError):
            self.assertRaises(OSError, backup.rehearse, folder)
        self.assertEqual(backup.load(folder), self.data)
