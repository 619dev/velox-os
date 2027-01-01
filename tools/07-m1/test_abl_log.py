# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from abl_log import analyze, SCRIPT
from abl_log_driver import inspect
from rehearse import record


class AblLog(unittest.TestCase):
    def test_counter_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"log"
            script = SCRIPT.replace("/proc/bootloader_log", str(path))
            def sample():
                raw = subprocess.check_output(["sh", "-c", script], text=True)
                self.assertNotIn("private", raw)
                return analyze(raw.strip())
            self.assertEqual(sample(), record("abl-log-03"))
            path.write_text("Kernel Size Actual: 0X0242DA00 private\nKernel Size 1: 0x21fe000\n"
                            "KernelSize: 379356160\nprivate 37935616\n"
                            "Failed to get size of kernel region\nShutting Down UEFI Boot Services: 10 ms\n")
            data = sample()
            for key in ("stock_size", "panel_size", "size_failure", "exit_announcement"):
                self.assertEqual(data["counts"][key], 1)
            self.assertEqual(data["counts"]["kernel_size"], 3)
            self.assertFalse(data["trial_attribution_verified"] or data["native_boot_verified"])
            path.unlink()
            path.symlink_to("/dev/null")
            self.assertFalse(sample()["available"])

    def test_reject_extra_output(self):
        for raw in ("", "unavailable extra", "0 "*13, "2 "*14, "1 "*13+"65537", "0 "*14+"log"):
            self.assertRaises(ValueError, analyze, raw)

    def test_driver(self):
        self.assertRaises(ValueError, inspect, bytes(4096))
        driver = record("abl-log-driver")
        self.assertTrue(driver["module_in_vendor_dlkm"] and driver["proc_show_stores_final_nul"])
        self.assertFalse(driver["listed_in_vendor_dlkm_modules_load"] or driver["runtime_binding_verified"]
                         or driver["manual_module_load_performed"])
