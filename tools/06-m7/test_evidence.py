from pathlib import Path
import tempfile
import unittest

from report import check


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        record = Path(__file__).resolve().parents[2] / "docs/06-m7/results.txt"
        self.events = record.read_text()
        (self.root / "boot.log").write_text(self.events)
        for n in ("1", "2"):
            d = self.root / n
            d.mkdir()
            args = "root=PARTUUID=example systemd.wants=m5.service"
            if n == "2":
                args += " velox.checkpoint=" + "a"*64
            (self.root / (n + ".conf")).write_text("DEFAULT velox-B\n  APPEND " + args + "\n")
            marker = "M67 pre-checkpoint" if n == "1" else "M67 checkpoint verified"
            (d / "serial.log").write_text("\n".join([
                "Kernel command line: " + args, "EXT4-fs (vda2): mounted filesystem",
                "V4 ready volume=test", "M65 B schema=2 notes=10 jpeg=10", marker,
                "desktop page=Home", 'V4 verified installed id="org.example.notes"',
                "W2 handshake", "V5 storage.get OK", "V5 files.read OK", "reboot: Power down"]))
            (d / "host.log").write_text("\n".join([
                "desktop page=Home", "V4 application frame", "V5 storage.get OK",
                "V5 files.read OK", "W1 present home"]))

    def test_summary(self):
        self.assertEqual(check(self.root), self.events.strip())

    def test_missing_event(self):
        for line in self.events.splitlines():
            with self.subTest(line=line):
                (self.root / "boot.log").write_text(self.events.replace(line, ""))
                with self.assertRaises(ValueError):
                    check(self.root)

    def test_missing_readback(self):
        for path, token in (("2/serial.log", "M67 checkpoint verified"),
                            ("2/host.log", "V5 files.read OK"),
                            ("2/serial.log", "V5 storage.get OK"),
                            ("1/serial.log", "reboot: Power down"),
                            ("2.conf", "velox.checkpoint="),
                            ("2/serial.log", "root=PARTUUID=")):
            f = self.root / path
            original = f.read_text()
            with self.subTest(path=path, token=token):
                f.write_text(original.replace(token, ""))
                with self.assertRaises(ValueError):
                    check(self.root)
                f.write_text(original)
