import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from power_review import verify
from nv_guard import GuardedVault, read_nv


class PowerTest(unittest.TestCase):
    def setUp(self):
        part = "8f22e7fc-b7b6-4c43-93de-b77ca69b9170"
        self.profile = dict(board_id="fixture", model="Synthetic", partuuid=part,
                            root="mmcblk0p2", data="mmcblk0p3", volume="demo",
                            off_mv=10, on_mv=100, dwell_ms=10, max_gap_ms=10)
        boot = (f"Linux version test\nMachine model: Synthetic\nKernel command line: root=PARTUUID={part}\n"
                "EXT4-fs (mmcblk0p2): mounted filesystem\n")
        app = ("V4 ready volume=demo\nM67 checkpoint verified\ndesktop page=Locked\n"
               "V5 storage.get OK\nV5 files.read OK\n")
        self.logs = [(boot + app).encode(), (boot + "EXT4-fs (mmcblk0p3): recovery complete\n"
                                           + app + "reboot: Power down").encode()]
        self.capture = dict(board_id="fixture", last_read_ms=0, next_boot_ms=40,
                            samples=[[2, 100], [10, 0], [20, 0], [30, 100]],
                            uart_sha256=[hashlib.sha256(b).hexdigest() for b in self.logs])

    def test_synthetic(self):
        verify(self.profile, self.capture, self.logs)

    def test_rejections(self):
        for change in (dict(board_id="x"), dict(next_boot_ms=25), dict(last_read_ms=5),
                       dict(samples=[[2, 100], [10, 100], [20, 100], [30, 100]]),
                       dict(samples=[[2, 100], [10, 0], [21, 0], [30, 100]]),
                       dict(samples=[[2, 100], [10, 0], [19, 0], [28, 100]])):
            with self.assertRaises(ValueError):
                verify(self.profile, {**self.capture, **change}, self.logs)
        for change in (dict(volume="other"), dict(data="mmcblk0p2"), dict(model="QEMU")):
            with self.assertRaises(ValueError):
                verify({**self.profile, **change}, self.capture, self.logs)
        for addition in (b"reboot: Restarting system", b"reboot: Power down", b"Kernel panic"):
            first = self.logs[0] + addition
            self.capture["uart_sha256"][0] = hashlib.sha256(first).hexdigest()
            with self.assertRaises(ValueError):
                verify(self.profile, self.capture, [first, self.logs[1]])


class NVTest(unittest.TestCase):
    def test_replay(self):
        with tempfile.TemporaryDirectory() as folder:
            head = Path(folder) / "head"
            head.write_bytes(b'{"generation":2}')
            pin = hashlib.sha256(head.read_bytes()).digest()
            store = GuardedVault(folder, folder, lambda: pin)
            self.assertEqual(store.read()["generation"], 2)
            head.write_bytes(b'{"generation":1}')
            with self.assertRaises(ValueError):
                store.read()

    @patch("nv_guard.subprocess.run")
    def test_wrong_name(self, run):
        run.return_value.stdout = b"  name: unknown\n"
        with self.assertRaises(ValueError):
            read_nv("000b" + "1"*64)
        self.assertEqual(run.call_count, 1)


class EvidenceTest(unittest.TestCase):
    def test_campaign(self):
        from report import campaign
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cycles.csv"
            header = "generation,elapsed_s,stops,replay_denials\n"
            rows = [f"{i},{i * 20},6,2\n" for i in range(1, 361)]
            path.write_text(header + "".join(rows))
            self.assertIn("7200.000 seconds", campaign(path, 7200))
            for tail in ("", "360,7210,6,2\n", "360,7200,5,2\n", "361,7200,6,2\n"):
                path.write_text(header + "".join(rows[:-1]) + tail)
                with self.assertRaises(ValueError):
                    campaign(path, 7200)

    def test_positive_markers_required(self):
        from diagnostics import validate, COLUMNS
        rows = [COLUMNS, *[[f"M9-{n}", "0", "0", "0", "1", "0", "2", "0", "0"] for n in (1, 2)],
                *[[f"M10-{n}", *["0"]*6, "1", "1"] for n in (1, 2)]]
        validate(rows)
        for index in range(1, len(COLUMNS)):
            bad = rows[-1].copy()
            bad[index] = "1" if index <= 6 else "0"
            with self.assertRaises(ValueError):
                validate(rows[:-1] + [bad])
