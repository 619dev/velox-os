from pathlib import Path
import tempfile
import unittest

from report import STEPS, check, classify


class ReportTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        d = self.path / "1"
        d.mkdir()
        self.driver = self.path / "boot.log"
        self.driver.write_text("\n".join(STEPS))
        args = "root=PARTUUID=test velox.checkpoint=test"
        (self.path / "boot.conf").write_text("DEFAULT velox-B\n FDT /board.dtb\n APPEND " + args)
        self.serial = d / "serial.log"
        self.serial.write_text("\n".join([
            "Kernel command line: " + args, "EXT4-fs (vda2): mounted filesystem",
            "V4 ready volume=x", "M65 B schema=2 notes=10 jpeg=10", "M67 checkpoint verified",
            "M68 guest system socket 1", "M68 chromium socket 0 session address 0",
            'V4 verified installed id="org.example.notes"', "W2 handshake",
            "V5 storage.get OK", "V5 files.read OK", "reboot: Power down"]))
        (d / "host.log").write_text("\n".join([
            "desktop page=Home", "V4 application frame", "V5 storage.get OK",
            "V5 files.read OK", "W1 present home"]))

    def test_complete(self):
        self.assertEqual(check(self.path)[:-1], STEPS)

    def test_each_missing_stage(self):
        for stage in STEPS:
            self.driver.write_text("\n".join(x for x in STEPS if x != stage))
            with self.assertRaises(ValueError):
                check(self.path)

    def test_missing_guest_evidence(self):
        original = self.serial.read_text()
        for token in ("M68 chromium socket", "M67 checkpoint verified", "V5 files.read OK",
                      "root=PARTUUID=", "reboot: Power down"):
            self.serial.write_text(original.replace(token, "missing"))
            with self.assertRaises(ValueError):
                check(self.path)

    def test_unclassified_errors_remain_visible(self):
        self.assertEqual(classify("ERROR:dbus/test\nERROR:dbus/test Could not parse server address:"),
                         [0, 1, 0, 0, 1])
