"""Fault injection for redacted integration evidence."""
import csv
from pathlib import Path
import tempfile
import unittest

from report import check, HEADER, EXPECTED


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        stages = ["M65 rejected Signature", "M65 rejected Power", "M65 rejected Content",
                  "M65 signed slot published", "M64 validated work.raw 10 1 True",
                  "M64 backup and restore byte-identical 268435456"]
        with (self.root / "results.csv").open("w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(HEADER)
            for line in EXPECTED:
                fields = line.split()
                writer.writerow(fields)
                n, event, slot, _, _, migrated, ui = fields
                stages.append(f"M65 boot {n} {event} {slot}")
                folder = self.root / n
                folder.mkdir()
                serial = ["desktop page=Locked", "V4 ready volume="]
                if slot == "B":
                    serial.append("M65 B schema=2 notes=10 jpeg=10")
                if n in ("2", "3"):
                    serial.append("EXT4-fs (vdb): recovery complete")
                if ui == "1":
                    (folder / "host.log").write_text("desktop page=Home\nV5 storage.get OK\nV5 files.read OK")
                if not event.endswith("-cut"):
                    stages.append(f"M64 validated data.raw 10 1 {migrated == '1'}")
                    serial.append("reboot: Power down")
                if event == "confirm":
                    stages.append("M65 rejected stale receipt")
                (folder / "serial.log").write_text("\n".join(serial))
        (self.root / "boot.log").write_text("\n".join(stages + ["M65 PASS"]))

    def test_complete(self):
        self.assertEqual(len(check(self.root)), 7)

    def test_missing_gates(self):
        for name, marker in [("boot.log", "M65 rejected Signature"),
                             ("boot.log", "M65 rejected Power"),
                             ("boot.log", "M65 rejected Content"),
                             ("boot.log", "M65 rejected stale receipt"),
                             ("2/serial.log", "recovery complete"),
                             ("4/serial.log", "schema=2"),
                             ("6/host.log", "V5 files.read OK"),
                             ("6/serial.log", "reboot: Power down")]:
            with self.subTest(marker=marker):
                path = self.root / name
                original = path.read_text()
                path.write_text(original.replace(marker, "missing"))
                with self.assertRaises(ValueError):
                    check(self.root)
                path.write_text(original)

    def test_replayed_attempt(self):
        path = self.root / "results.csv"
        path.write_text(path.read_text().replace("read-cut,B,2", "read-cut,B,1"))
        with self.assertRaises(ValueError):
            check(self.root)

    def test_clean_shutdown_instead_of_cut(self):
        with (self.root / "1/serial.log").open("a") as f:
            f.write("\nreboot: Power down")
        with self.assertRaises(ValueError):
            check(self.root)
