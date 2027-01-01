# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from boot_log_layout import analyze, NAMES, SCRIPT
from display_status import regions
from rehearse import record


class BootLogLayout(unittest.TestCase):
    def test_categories(self):
        self.assertNotIn("/proc/", SCRIPT)
        self.assertNotIn("/dev/", SCRIPT.replace("2>/dev/null", ""))
        self.assertRaises(ValueError, regions, "name field;id")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            script = SCRIPT.replace("/sys/firmware/devicetree/base/reserved-memory", ".").replace(
                "/sys/bus/platform/drivers/bootloader_log", "./driver")
            def sample():
                raw = subprocess.check_output(["sh", "-c", script], cwd=base, text=True)
                self.assertNotIn("12345678", raw)
                return analyze(raw)
            outer, inner = [base/(n+"@12345678") for n in NAMES.split()]
            for node, length in ((outer, 475136), (inner, 65536)):
                node.mkdir()
                (node/"reg").write_bytes(struct.pack(">QQ", 12345678-length, length))
            (outer/"no-map").touch()
            self.assertEqual(sample(), record("boot-log-layout"))
            (inner/"status").write_bytes(b"disabled\0")
            (inner/"reg").write_bytes(struct.pack(">QQ", 12345678, 65536))
            self.assertEqual(sample()["relation"], "separate")
            self.assertEqual(sample()["boot_log"]["status"], "disabled")
            (inner/"reg").write_bytes(bytes(12))
            self.assertEqual(sample()["relation"], "unknown")

    def test_unknown_output(self):
        for data in ("", "regions 0 1 contains missing single\nunknown unknown\ndefault mapped\n0",
                     "regions 1 1 contains single single\ndefault nomap\ndefault mapped\n2"):
            self.assertRaises(ValueError, analyze, data)
