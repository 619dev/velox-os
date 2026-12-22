import csv
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from records import boots, limits
from board_series import check_series
from hardware import pin


class Preflight(unittest.TestCase):
    def test_series(self):
        captures = []
        for n in (0, 100):
            ids = [str(uuid4()), str(uuid4())]
            raw = [f"M613 boot_id={i}\nV5 files.read OK".encode() for i in ids]
            captures.append((dict(instrument="meter", last_read_ms=n, next_boot_ms=n+50,
                                  uart_sha256=ids, observations=[dict(boot_id=i) for i in ids]), raw))
        profile = dict(instrument="meter")
        check_series(profile, captures)
        with self.assertRaises(ValueError):
            check_series(profile, captures[::-1])
        with self.assertRaises(ValueError):
            check_series(profile, [captures[0], (dict(captures[0][0], last_read_ms=100,
                                                     next_boot_ms=150), captures[0][1])])
        captures[1][1][0] += b"\nstart operation timed out"
        with self.assertRaises(ValueError):
            check_series(profile, captures)

    @patch("hardware.read_nv", return_value=bytes(32))
    @patch("hardware.counter")
    def test_alternate(self, counter, digest):
        profile = dict(counter_name="counter", nv_name="even", odd_nv_name="odd")
        for n in (2, 3, 4):
            counter.return_value = n
            pin(dict(profile, generation=n))
            self.assertEqual(digest.call_args.args[0], "odd" if n % 2 else "even")
        counter.side_effect = [3, 4]
        with self.assertRaises(ValueError):
            pin(dict(profile, generation=3))
        counter.side_effect = PermissionError("locked")
        with self.assertRaises(PermissionError):
            pin(dict(profile, generation=4))

    def test_boot_series(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "boots.csv"
            rows = [["boot", "start_s", "end_s", "cut", "replay", "denied", "services", "timeouts"]]
            for i in range(121):
                rows.append([i+1, i*60, (i+1)*60, int(i < 120), int(i > 0), 1, 5, 0])

            def run(records):
                with path.open("w", newline="") as stream:
                    csv.writer(stream).writerows(records)
                return boots(path)

            self.assertIn("120 forced stops", run(rows))
            with self.assertRaises(ValueError):
                run(rows[:-1])
            for col, value in enumerate((99, 7230, "nan", 1, 0, 0, 4, 1)):
                broken = rows[-1].copy()
                broken[col] = value
                with self.assertRaises(ValueError):
                    run(rows[:-1] + [broken])

    def test_quota(self):
        root = Path(__file__).resolve().parents[2] / "docs/06-m13"
        limits(root / "quota.csv", set())
        with self.assertRaises(ValueError):
            limits(root / "first/quota.csv", set())
