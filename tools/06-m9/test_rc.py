from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from board_review import review
from report import STEPS, campaign, check


class BoardTest(unittest.TestCase):
    def setUp(self):
        self.part = str(uuid4())
        start = (f"Linux version test\nMachine model: Fixture\nKernel command line: root=PARTUUID={self.part}\n"
                 "EXT4-fs (mmcblk0p2): mounted filesystem\nV4 ready volume=demo\ndesktop page=Locked\n")
        self.logs = [start + "reboot: Restarting system", start +
                     "V5 storage.get OK\nV5 files.read OK\nreboot: Power down"]

    def test_sequence(self):
        review("Fixture", self.part, "mmcblk0p2", self.logs)

    def test_wrong_identity(self):
        for board, root in [("linux,dummy-virt", "mmcblk0p2"), ("Fixture", "vda2"),
                            ("Wrong", "mmcblk0p2"), ("Fixture", "mmcblk0p3")]:
            with self.assertRaises(ValueError):
                review(board, self.part, root, self.logs)

    def test_inconsistent_logs(self):
        for second in (self.logs[0], self.logs[1] + "\nKernel panic",
                       self.logs[1].replace("V5 files.read OK", ""),
                       self.logs[1].replace(self.part, str(uuid4())),
                       self.logs[1].replace(self.part, self.part + " root=/dev/sda1")):
            with self.assertRaises(ValueError):
                review("Fixture", self.part, "mmcblk0p2", [self.logs[0], second])


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "boot.log").write_text("\n".join(STEPS))
        for n in (1, 2):
            d = self.root / str(n)
            d.mkdir()
            args = "root=PARTUUID=test velox.checkpoint=example"
            (self.root / f"{n}.conf").write_text(f"DEFAULT velox-B\n  FDT /board.dtb\n  APPEND {args}")
            trace = ["Kernel command line: " + args, "EXT4-fs (vda2): mounted filesystem",
                     "V4 ready volume=x", "M65 B schema=2 notes=10 jpeg=10", "M67 checkpoint verified",
                     "M68 guest system socket 1", "M68 chromium socket 0 session address 1",
                     'V4 verified installed id="org.example.notes"', "W2 handshake",
                     "V5 storage.get OK", "V5 files.read OK"]
            if n == 2:
                trace.insert(2, "EXT4-fs (vdb): recovery complete")
                trace.append("reboot: Power down")
            (d / "serial.log").write_text("\n".join(trace))
            (d / "host.log").write_text("desktop page=Home V4 application frame V5 storage.get OK V5 files.read OK")

    def test_boot_chain(self):
        self.assertEqual(len(check(self.root)), 2)

    def test_missing_restart_evidence(self):
        path = self.root / "2/serial.log"
        before = path.read_text()
        for token in ("recovery complete", "chromium socket 0", "checkpoint verified",
                      "V5 files.read OK", "reboot: Power down"):
            path.write_text(before.replace(token, ""))
            with self.assertRaises(ValueError):
                check(self.root)

    def test_campaign(self):
        path = self.root / "cycles.csv"
        header = "generation,elapsed_s,stops,replay_denials\n"
        path.write_text(header + "1,1,6,2\n2,2,6,2\n")
        self.assertIn("12 SIGKILL", campaign(path, 2))
        with self.assertRaises(ValueError):
            campaign(path)
        for last in ("3,2,6,2", "2,1,6,2", "2,2,5,2", "2,2,6,1", "2,35,6,2"):
            path.write_text(header + "1,1,6,2\n" + last)
            with self.assertRaises(ValueError):
                campaign(path, 2)


class ReceiptTest(unittest.TestCase):
    def test_git_object_formats(self):
        from manifest import revision_format
        self.assertEqual(revision_format("a"*64), "sha256")
        self.assertEqual(revision_format("b"*40), "sha1")
        for bad in ("a"*7, "a"*41, "g"*64):
            with self.assertRaises(ValueError):
                revision_format(bad)
