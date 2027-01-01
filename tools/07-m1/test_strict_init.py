import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from modified_init import entries
from rehearse import record
from target import fallback, strict_init


class StrictEntry(unittest.TestCase):
    def test_same_candidate(self):
        candidate = record("strict-target")["kernel_sha256"]
        self.assertNotEqual(candidate, record("target")["kernel_sha256"])
        for name in ("strict-v4", "strict-fallback"):
            report = record(name)
            self.assertEqual(report["kernel_sha256"], candidate)
            self.assertFalse(report["native_boot_verified"])
        cases = record("strict-fallback")["cases"]
        self.assertEqual(set(cases), set(fallback.MODES))
        for key, case in cases.items():
            self.assertEqual(case["canary_ran"], key == "baseline-broken")
            self.assertEqual(case["qmp_reason"], "guest-reset" if key == "return" else "guest-shutdown")

    def test_source_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/"main.c"
            source.write_text("unexpected")
            with self.assertRaises(ValueError):
                strict_init.generate(source, Path(tmp))
        with self.assertRaises(ValueError):
            strict_init.patch("#include <linux/init.h>")

    def test_synthetic_executable(self):
        with patch.object(fallback, "compress", lambda data: data):
            data = fallback.payload(603072, b"test", False)
        mode, length, _ = entries(data)[b"init"]
        self.assertEqual((mode, length), (0o100755, 603072))
        with self.assertRaises(ValueError):
            fallback.payload(1, b"test", False)

    def test_no_external_execution(self):
        seq = [fallback.RUN, "Failed to execute /velox-init", fallback.STOP, "reboot: Power down"]
        self.assertTrue(fallback.verify("\n".join(seq), "broken", "a")["fallback_refused"])
        for bad in (fallback.CANARY, fallback.EXTERNAL, "Kernel panic", "reboot: Restarting system",
                    fallback.STOP, "VELOX07 board checks complete"):
            with self.assertRaises(ValueError):
                fallback.verify("\n".join(seq+[bad]), "broken", "a")
        with self.assertRaises(ValueError):
            fallback.verify("\n".join(seq), "baseline-broken", "a")

    def test_return_requires_matching_result(self):
        seq = [fallback.RUN, "VELOX07 waffle pid1 root-ro worker-ready run=abc",
               "VELOX07 board checks complete", "reboot: Restarting system"]
        log = "\n".join(seq)
        self.assertTrue(fallback.verify(log, "return", "abc")["worker_ready"])
        for mode, label in (("stale-return", "abc"), ("return", "other"), ("override", "abc")):
            with self.assertRaises(ValueError):
                fallback.verify(log, mode, label)
