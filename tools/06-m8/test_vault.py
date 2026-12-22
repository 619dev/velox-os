from pathlib import Path
import sys
import tempfile
import unittest

for mod in ("06-m3", "06-m4", "06-m6"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / mod))

from migrate import checksum
from selector import Selector, State
from vault import Vault


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = Path(workspace.name)
        self.media = root / "media"
        self.media.mkdir()
        self.trust = root / "authority"
        self.v = Vault(self.media, self.trust)
        self.v.provision()
        self.v.base.write_bytes(bytes(65536))
        self.root = self.media / "B.raw"
        self.root.write_bytes(b"known good")
        self.hashes = {"B": checksum(self.root)}
        self.state = self.media / "state"
        Selector(self.media, self.hashes).save(State("B"))
        for i in (1, 2):
            self.v.live.write_bytes(bytes([i])*65536)
            self.v.seal(i, self.hashes, None, {})
        self.expected = checksum(self.v.live)
        self.state.write_bytes(b"torn")
        self.v.live.write_bytes(bytes(4096))

    def test_fault_sequence(self):
        self.v.authorize(2)
        for point in ("volume", "partial", "synced", "renamed", "repaired", "committed"):
            def stop(stage):
                if stage == point:
                    raise InterruptedError(stage)
            with self.assertRaisesRegex(InterruptedError, point):
                Vault(self.media, self.trust).recover(2, stop)
        self.assertEqual(self.v.ready(2)["target"], self.expected)

    def test_replay(self):
        for generation in (0, 1, 3):
            with self.assertRaisesRegex(ValueError, "stale generation"):
                self.v.authorize(generation)
        self.v.authorize(2)
        self.v.recover(2)
        with self.assertRaises(ValueError):
            self.v.recover(2)
        with self.assertRaises(ValueError):
            self.v.authorize(2)
        with self.assertRaises(ValueError):
            self.v.seal(2, self.hashes, None, {})

    def test_rollback_in_place(self):
        for name in ("record", "delta"):
            path = self.media / "2" / name
            original = path.read_bytes()
            path.write_bytes((self.media / "1" / name).read_bytes())
            with self.assertRaises(ValueError):
                self.v.authorize(2)
            path.write_bytes(original)

    def test_missing_trust(self):
        self.v.head.unlink()
        with self.assertRaises(FileNotFoundError):
            self.v.recover(2)
        with self.assertRaises(FileExistsError):
            self.v.provision()

    def test_conflicting_slot(self):
        self.v.authorize(2)
        Selector(self.media, self.hashes).save(State("A"))
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.v.recover(2)
        self.assertEqual(self.v.live.stat().st_size, 4096)

    def test_new_writes(self):
        self.v.authorize(2)
        self.v.live.write_bytes(b"later")
        with self.assertRaisesRegex(ValueError, "live writes"):
            self.v.recover(2)
        self.assertEqual(self.v.live.read_bytes(), b"later")

    def test_tampered_inputs(self):
        self.v.authorize(2)
        for path in (self.root, self.v.base, self.media / "2/state",
                     self.media / "2/delta", self.media / "2/record"):
            old = path.read_bytes()
            path.write_bytes(b"corrupt")
            with self.assertRaises(ValueError):
                self.v.recover(2)
            self.assertEqual(self.v.live.stat().st_size, 4096)
            path.write_bytes(old)

    def test_boot_gate(self):
        self.v.authorize(2)
        with self.assertRaises(ValueError):
            self.v.ready(2)
        self.v.recover(2)
        self.v.live.write_bytes(bytes(65536))
        with self.assertRaises(ValueError):
            self.v.ready(2)
