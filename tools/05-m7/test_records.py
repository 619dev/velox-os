from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from check_records import BASE, check_cycles, check_faults, check_load


class RecordsTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        for name in ("cycles.csv", "compat.csv", "keys.txt", "load.csv", "stress.txt",
                     "service-events.txt", "phone-faults.txt"):
            (self.root / name).write_bytes((BASE / name).read_bytes())

    def change(self, name, before, after):
        path = self.root / name
        text = path.read_text()
        self.assertIn(before, text)
        path.write_text(text.replace(before, after, 1))

    def test_snapshot(self):
        check_cycles(self.root)
        check_faults(self.root)
        self.assertEqual(check_load(self.root)[0], 163)

    def test_duplicate_round(self):
        self.change("cycles.csv", "2,gtk", "1,gtk")
        with self.assertRaisesRegex(ValueError, "cycles"):
            check_cycles(self.root)

    def test_nonfinite_time(self):
        self.change("load.csv", "1,41.1480330600001", "1,nan")
        with self.assertRaisesRegex(ValueError, "invalid cycle"):
            check_load(self.root)

    def test_false_summary(self):
        self.change("stress.txt", "delta 2264", "delta 0")
        with self.assertRaisesRegex(ValueError, "PSS summary"):
            check_load(self.root)

    def test_camera_delivery(self):
        self.change("phone-faults.txt", "camera revoke samples 0", "camera revoke samples 1")
        with self.assertRaisesRegex(ValueError, "sample count"):
            check_faults(self.root)

    def test_reused_session(self):
        self.change("phone-faults.txt", "m7c 15 network", "m7c 14 network")
        with self.assertRaisesRegex(ValueError, "duplicate ID"):
            check_faults(self.root)
