from pathlib import Path
import sys
import tempfile
import unittest
from uuid import uuid4

for module in ("06-m3", "06-m4"):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / module))

from board import extlinux
from delta import BLOCK, HEADER, capture, restore
from migrate import checksum
from repair import pin, repair
from selector import State, Selector


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backup = self.root / "backup"
        self.backup.mkdir()
        digests = {}
        for slot in "AB":
            image = self.root / (slot + ".raw")
            image.write_bytes(slot.encode())
            digests[slot] = checksum(image)
        self.live = Selector(self.root, digests)
        self.copy = Selector(self.backup, digests)
        self.live.save(State("B"))
        self.copy.save(State("B"))
        self.trusted = pin(self.live)
        self.state = self.root / "state"
        self.state.write_bytes(b"broken")

    def test_partial_repair_and_retry(self):
        for point in ("partial", "synced", "renamed", "durable"):
            self.state.write_bytes(b"broken")

            def stop(stage):
                if stage == point:
                    raise InterruptedError

            self.live.hook = stop
            with self.assertRaises(InterruptedError):
                repair(self.live, self.backup, self.trusted)
            self.live.hook = lambda stage: None
            self.assertEqual(repair(self.live, self.backup, self.trusted), "B")
            self.assertEqual(self.live.select(), ("B", None))

    def test_wrong_checkpoint(self):
        self.copy.save(State("A"))
        with self.assertRaises(ValueError):
            repair(self.live, self.backup, self.trusted)
        self.assertEqual(self.state.read_bytes(), b"broken")

    def test_invalid_root(self):
        (self.root / "B.raw").write_bytes(b"x")
        with self.assertRaises(ValueError):
            repair(self.live, self.backup, self.trusted)
        self.assertEqual(self.state.read_bytes(), b"broken")

    def test_conflict(self):
        self.live.save(State("A"))
        with self.assertRaises(ValueError):
            repair(self.live, self.backup, self.trusted)
        self.assertEqual(self.live.read(), State("A"))

    def test_trial(self):
        self.copy.save(State("B", "A", "trial", 1))
        with self.assertRaises(ValueError):
            repair(self.live, self.backup, checksum(self.backup / "state"))
        self.live.save(State("A", "B", "trial", 1))
        with self.assertRaises(ValueError):
            pin(self.live)

    def checkpoint(self):
        self.base = self.root / "base"
        self.patch = self.root / "change"
        self.dest = self.root / "live"
        self.base.write_bytes(bytes(BLOCK * 5))
        self.dest.write_bytes(b"X"*BLOCK + bytes(BLOCK*2) + b"Y"*BLOCK + bytes(BLOCK))
        return capture(self.base, self.dest, self.patch)

    def test_sparse_recovery(self):
        digest = self.checkpoint()
        before = checksum(self.dest)
        self.dest.write_bytes(b"bad")
        self.dest.with_suffix(".rebuilding").write_bytes(b"torn")
        restore(self.base, self.patch, digest, self.dest)
        self.assertEqual(checksum(self.dest), before)
        self.assertEqual(self.patch.stat().st_size, HEADER.size + 2*(8+BLOCK))

    def test_bad_delta(self):
        digest = self.checkpoint()
        raw = self.patch.read_bytes()
        before = checksum(self.dest)
        for bad in (raw[:-1], raw + raw[HEADER.size:], raw[:HEADER.size],
                    raw[:HEADER.size] + b"\xff"*8 + raw[HEADER.size+8:]):
            self.patch.write_bytes(bad)
            for expected in (digest, checksum(self.patch)):
                with self.assertRaises(ValueError):
                    restore(self.base, self.patch, expected, self.dest)
                self.assertEqual(checksum(self.dest), before)

    def test_wrong_base(self):
        digest = self.checkpoint()
        self.base.write_bytes(b"Z"*BLOCK*5)
        before = checksum(self.dest)
        with self.assertRaises(ValueError):
            restore(self.base, self.patch, digest, self.dest)
        self.assertEqual(checksum(self.dest), before)

    def test_board(self):
        roots = {slot: str(uuid4()) for slot in "AB"}
        self.assertIn("root=PARTUUID=" + roots["B"], extlinux("B", roots))
        with self.assertRaises(ValueError):
            extlinux("A", roots, "ttyS0 init=x")
        with self.assertRaises(ValueError):
            extlinux("A", dict(roots, B=roots["A"]))
