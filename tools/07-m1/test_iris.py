# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import unittest

from rehearse import record
from target.iris import FILES, PANEL, validate


class IrisFirmware(unittest.TestCase):
    def test_pinned_firmware(self):
        root = Path(__file__).parent / "target"
        rows = (root / "iris.sha256").read_text().splitlines()
        self.assertEqual([row.split()[1] for row in rows], list(FILES))
        self.assertEqual(len(set(rows)), 6)
        self.assertEqual(PANEL, "pxlw_i7_panel_AA545_P_3_A0005_dsc_cmd.fw")
        report = record("iris")
        self.assertEqual(report["firmware_bytes"], sum(FILES.values()))
        self.assertTrue(report["virtual_hardware"])
        self.assertFalse(report["physical_display_verified"] or report["native_boot_verified"])

    def test_loader(self):
        for case, count, status in (("full", 6, 0), ("missing", 0, 2), ("damaged", 5, 74)):
            lines = ["Linux version 6.1.174-velox-target test", "Machine model: linux,dummy-virt",
                     "Run /velox-init as init process"]
            lines.extend(f"[1] VXIRIS matched {i}" for i in range(count))
            lines.extend([f"VXIRIS result {status}", "reboot: Power down"])
            log = "\n".join(lines)
            self.assertEqual(validate(log, case), record("iris")["cases"][case])
            for bad in (log+"\nKernel panic", log.replace("VXIRIS result", "VXIRIS other"),
                        log+"\nVXIRIS matched 0", log.replace("Power down", "restart")):
                self.assertRaises(ValueError, validate, bad, case)
