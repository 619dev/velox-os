from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from boot_summary import BOOT_MODES, STEPS, collect


class BootSummaryTest(unittest.TestCase):
    def test_requires_ordered_logs_and_driver_success(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / "report"
            lines = []
            for n, mode in enumerate(BOOT_MODES, 1):
                lines.extend([f"{n} {mode} {n}.1", f"PASS {n} {mode}"])
                (root / f"{n}.log").write_bytes(b"\n".join(STEPS))
            report.write_text("\n".join(lines[:-1]))
            with self.assertRaisesRegex(ValueError, "incomplete"):
                collect(root)
            report.write_text("\n".join(lines))
            self.assertEqual(collect(root)[-1], (42, "restore", "1970-01-01T00:00:42+00:00", "PASS"))
            for invalid in (STEPS[::-1], STEPS + (b"Kernel panic",)):
                (root / "42.log").write_bytes(b"\n".join(invalid))
                with self.assertRaisesRegex(ValueError, "boot 42"):
                    collect(root)
