import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import boot_backup as backup
from rehearse import record


class BootBackup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.manifest = self.folder / "manifest.json"
        images = {}
        for name in backup.PARTS:
            path = self.folder / (name + ".img")
            path.write_bytes(bytes(4096))
            path.chmod(0o600)
            images[name] = dict(size=4096, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        self.data = dict(slot="b", build=record("receipt")["build"], images=images)
        self.manifest.write_text(json.dumps(self.data))
        self.manifest.chmod(0o600)

    def test_capacity(self):
        for name in backup.PARTS:
            size = record("boot-backup")["partitions"][name]["bytes"]
            backup.capacity(name, size)
            with self.assertRaises(ValueError):
                backup.capacity(name, size - 4096)
        with self.assertRaises(ValueError):
            backup.capacity("vbmeta", 12288)

    def test_wrong_slot_or_set(self):
        for changes in (dict(slot="a"), dict(images={}), dict(build="other")):
            self.manifest.write_text(json.dumps(dict(self.data, **changes)))
            with self.assertRaisesRegex(ValueError, "wrong backup set"):
                backup.rehearse(self.folder)

    def test_private_files(self):
        self.manifest.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "private file"):
            backup.rehearse(self.folder)
        self.manifest.unlink()
        self.manifest.symlink_to(self.folder / "boot.img")
        with self.assertRaisesRegex(ValueError, "private file"):
            backup.rehearse(self.folder)

    def test_offline_copy_and_corruption(self):
        def layout(name, head, size):
            return record("modified-init")["header"] if name == "init_boot" else record("layout")[name]

        with patch.object(backup, "adb", side_effect=AssertionError), patch.object(backup, "capacity"), \
             patch.object(backup, "parse", side_effect=layout), patch.object(backup, "OTA", self.data["images"]):
            result = backup.rehearse(self.folder)
            self.assertTrue(result["file_replay_verified"])
            self.assertFalse(result["device_restore_verified"])
            self.assertNotIn("sha256", json.dumps(result))
            (self.folder / "boot.img").write_bytes(b"x"*4096)
            with self.assertRaisesRegex(ValueError, "backup mismatch"):
                backup.rehearse(self.folder)
            self.assertFalse(list(self.folder.glob("replay-*")))

    def test_duplicate_node(self):
        def shell(*args):
            return "/dev/block/sde1" if args[0] == "readlink" else "4096"
        with patch.object(backup, "capacity"), self.assertRaisesRegex(ValueError, "duplicate partition"):
            backup.inventory(shell)
