"""Swap the complete untrusted media tree while retaining the external trust store."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

for name in ("06-m3", "06-m4", "06-m6", "06-m8"):
    sys.path.append(str(Path(__file__).resolve().parents[1] / name))

from migrate import checksum
from selector import State, Selector
from vault import Vault


class MediaTest(unittest.TestCase):
    def test_whole_media_replay(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            authority = base / "authority"
            live = base / "current"
            old = base / "rollback"
            live.mkdir()
            vault = Vault(live, authority)
            vault.provision()
            vault.base.write_bytes(bytes(65536))
            root = live / "B.raw"
            root.write_bytes(b"trusted image")
            hashes = {"B": checksum(root)}
            Selector(live, hashes).save(State("B"))
            vault.live.write_bytes(b"V" * 65536)
            vault.seal(1, hashes, None, {})
            shutil.copytree(live, old)
            vault.live.write_bytes(b"W" * 65536)
            vault.seal(2, hashes, None, {})
            latest = checksum(vault.head)
            replay = Vault(old, authority)
            with self.assertRaisesRegex(ValueError, "stale generation"):
                replay.checked(1)
            with self.assertRaises(FileNotFoundError):
                replay.checked(2)
            (old / "1").rename(old / "2")
            with self.assertRaisesRegex(ValueError, "untrusted record"):
                replay.checked(2)
            self.assertEqual(checksum(vault.head), latest)
            vault.checked(2)
