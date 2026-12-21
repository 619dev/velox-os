"""Crash each metadata transition in a separate disposable process."""
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

from selector import Selector, State

HEALTH = dict(data=True, services=True, desktop=True, input_ok=True)
DIGESTS = {s: hashlib.sha256(s.encode()).hexdigest() for s in "AB"}


def crash_transition(directory, action, point):
    def interrupt(stage):
        if point == stage:
            os.kill(os.getpid(), signal.SIGKILL)
    selector = Selector(directory, DIGESTS, interrupt)
    if action == "confirm":
        selector.confirm(selector.read(), **HEALTH)
    elif action == "stage":
        selector.stage()
    else:
        selector.select()


class TestSelector(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name)
        for slot in "AB":
            (self.path / f"{slot}.raw").write_text(slot)
        self.selector = Selector(self.path, DIGESTS)
        self.selector.save(State())

    def test_power_cut_matrix(self):
        for action in ("stage", "attempt", "confirm", "rollback"):
            for point in ("partial", "synced", "renamed", "durable"):
                with self.subTest(action=action, point=point):
                    s = self.selector
                    s.save(State())
                    if action != "stage":
                        s.stage()
                    if action in ("confirm", "rollback"):
                        s.select()
                    if action == "rollback":
                        s.select()
                    before = s.read()
                    child = subprocess.run([sys.executable, "-B", __file__, self.path, action, point])
                    self.assertEqual(child.returncode, -signal.SIGKILL)
                    restored = Selector(self.path, DIGESTS)
                    state = restored.read()
                    if point in ("partial", "synced"):
                        self.assertEqual(state, before)
                    elif action == "stage":
                        self.assertEqual((state.active, state.trial, state.attempt), ("A", "B", 0))
                    elif action == "attempt":
                        self.assertEqual(state, State("A", "B", before.generation, 1))
                    else:
                        self.assertEqual(state, State("B" if action == "confirm" else "A"))
                    # Without confirmation the boot loop always ends within two trials.
                    slots = [restored.select()[0] for _ in range(3)]
                    self.assertEqual(slots[-1], state.active)
                    self.assertEqual(restored.read(), State(state.active))

    def test_receipts_and_health(self):
        s = self.selector
        s.stage()
        _, old = s.select()
        for key in HEALTH:
            with self.assertRaises(ValueError):
                s.confirm(old, **{**HEALTH, key: False})
        s.select()
        self.assertEqual(s.select(), ("A", None))
        s.stage()
        _, fresh = s.select()
        with self.assertRaises(ValueError):
            s.confirm(old, **HEALTH)
        s.confirm(fresh, **HEALTH)
        with self.assertRaises(ValueError):
            s.confirm(fresh, **HEALTH)
        s.stage()
        self.assertEqual(s.select()[0], "A")
        s.select()
        self.assertEqual(s.select(), ("B", None))

    def test_corrupt_candidate(self):
        s = self.selector
        s.stage()
        _, ticket = s.select()
        (self.path / "B.raw").write_bytes(b"damaged")
        with self.assertRaises(ValueError):
            s.confirm(ticket, **HEALTH)
        self.assertEqual(s.select(), ("A", None))
        with self.assertRaises(ValueError):
            s.stage()

    def test_recovery_independent_of_metadata(self):
        s = self.selector
        (self.path / "state").write_bytes(b"damaged")
        with self.assertRaises(ValueError):
            s.select()
        self.assertEqual(s.select(rescue=True), ("A", None))
        (self.path / "A.raw").unlink()
        with self.assertRaises(ValueError):
            s.select(rescue=True)


if __name__ == "__main__":
    if len(sys.argv) == 4:
        crash_transition(*sys.argv[1:])
    else:
        unittest.main()
