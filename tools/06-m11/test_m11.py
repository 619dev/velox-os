import hashlib
from pathlib import Path
import tempfile
import unittest

from board import bind
from nv_recovery import GuardedVault, reconcile, select, transition
from vault import save


class Publication(unittest.TestCase):
    def test_interrupted_publish(self):
        for point in ("saved", "replaced", "published"):
            with self.subTest(point=point), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                store = GuardedVault(root, root / "authority", lambda: self.pin)
                store.provision()
                self.pin = hashlib.sha256(store.head.read_bytes()).digest()

                def stop(stage):
                    if stage == point:
                        raise InterruptedError

                def update():
                    save(store.head, dict(generation=1, status="sealed"))

                with self.assertRaises(InterruptedError):
                    transition(store, update, lambda pin: setattr(self, "pin", pin), stop)
                for _ in range(2):
                    self.assertEqual(reconcile(store)["generation"], int(point == "published"))

    def test_missing_pin_or_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "head").write_bytes(b"bad")
            with self.assertRaises(ValueError):
                select(root, bytes(32))
            (root / "previous").symlink_to(root / "head")
            with self.assertRaises(ValueError):
                select(root, bytes(32))


class Board(unittest.TestCase):
    def setUp(self):
        part = "8f22e7fc-b7b6-4c43-93de-b77ca69b9170"
        self.profile = dict(board_id="test", model="Synthetic", partuuid=part, volume="demo",
                            root="mmcblk0p2", data="mmcblk0p3", slot_b_sha256="b"*64,
                            off_mv=10, on_mv=100, dwell_ms=10, max_gap_ms=10)
        self.record = dict(marker="a"*64, slot="B", hashes={"B": "b"*64})
        boot = ("Linux version test\nMachine model: Synthetic\nKernel command line: root=PARTUUID="
                + part + " velox.checkpoint=" + "a"*64 + "\nEXT4-fs (mmcblk0p2): mounted filesystem\n")
        app = ("V4 ready volume=demo\nM67 checkpoint verified\ndesktop page=Locked\n"
               "V5 storage.get OK\nV5 files.read OK\n")
        self.logs = [(boot + app).encode(), (boot + "EXT4-fs (mmcblk0p3): recovery complete\n"
                     + app + "W1 browser closed cleanly\nM4 closed pid=5\nT2 empty id=3\nreboot: Power down").encode()]

    def check(self, logs):
        observations = [dict(model="Synthetic", partuuid=self.profile["partuuid"], root="mmcblk0p2",
                             marker="a"*64, boot_id=f"89fc6229-6a58-4166-9469-4e6a1a07ad2{n}")
                        for n in (1, 2)]
        capture = dict(observations=observations, board_id="test", last_read_ms=0, next_boot_ms=40,
                       samples=[[2, 100], [10, 0], [20, 0], [30, 100]],
                       uart_sha256=[hashlib.sha256(b).hexdigest() for b in logs])
        bind(self.profile, capture, logs, self.record)

    def test_synthetic(self):
        self.check(self.logs)

    def test_reject(self):
        for marker in (b"W1 browser closed cleanly", b"velox.checkpoint=", b"recovery complete"):
            with self.assertRaises(ValueError):
                self.check([self.logs[0], self.logs[1].replace(marker, b"")])
        with self.assertRaises(ValueError):
            self.check([self.logs[0] + b"devtools_pipe_handler", self.logs[1]])
        self.record["slot"] = "A"
        with self.assertRaises(ValueError):
            self.check(self.logs)


class Observation(unittest.TestCase):
    def test_mounted_root(self):
        import os
        from observe import observe
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            part = "8f22e7fc-b7b6-4c43-93de-b77ca69b9170"
            marker = hashlib.sha256(b"checkpoint").hexdigest()
            files = {"sys/firmware/devicetree/base/model": "Synthetic\0",
                     "proc/sys/kernel/random/boot_id": "89fc6229-6a58-4166-9469-4e6a1a07ad21",
                     "proc/cmdline": f"root=PARTUUID={part} velox.checkpoint={marker} private=omit",
                     "srv/checkpoint.bin": "checkpoint", "mmcblk0p2/partition": "2"}
            for path, value in files.items():
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text(value)
            dev = root.stat().st_dev
            for path in (f"sys/dev/block/{os.major(dev)}:{os.minor(dev)}", f"dev/disk/by-partuuid/{part}"):
                (root / path).parent.mkdir(parents=True)
                (root / path).symlink_to(root / "mmcblk0p2")
            result = observe(root)
            self.assertEqual(result["root"], "mmcblk0p2")
            self.assertNotIn("private", str(result))
            (root / "srv/checkpoint.bin").write_text("wrong")
            with self.assertRaises(ValueError):
                observe(root)
