# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from rehearse import record
from target.vkms import validate, reference


class VirtualDisplay(unittest.TestCase):
    def test_composed_output(self):
        log = """Linux version 6.1.174-velox-target test
Machine model: linux,dummy-virt
Load bootconfig: 232 bytes
Run /velox-init as init process
[drm] Initialized vkms 1.0
VXFRAME atomic 12ab 5c3a9ce7
VXFRAME non-DSI rejected
VXFRAME invalid rejected 5c3a9ce7
VXFRAME mode preserved
VXFRAME atomic cdef f9d53695
VXFRAME done
reboot: Power down
"""
        label = "0"*24 + "12abcdef"
        result = validate(log, label)
        self.assertEqual(result["order"], ["12ab", "cdef"])
        self.assertTrue(result["atomic"] and result["invalid_preserved"] and result["non_dsi_rejected"])
        copy = log.replace("VXFRAME invalid", "VXFRAME rebound 5c3a9ce7\nVXFRAME invalid")
        self.assertEqual(validate(copy, label, rebind=True), result)
        self.assertRaises(ValueError, validate, copy, label)
        self.assertRaises(ValueError, validate, log, label, rebind=True)
        self.assertRaises(ValueError, validate, copy.replace("rebound 5c3a9ce7", "rebound f9d53695"),
                          label, rebind=True)
        recorded = record("vkms-rebind")
        self.assertTrue(recorded["cloned_mode_crc_preserved"] and recorded["virtual_hardware"])
        self.assertFalse(recorded["physical_display_verified"] or recorded["native_boot_verified"])
        self.assertEqual(recorded["composed_crc32"], {k: reference(k) for k in recorded["order"]})
        for wrong in ("0"*32, label[:-1], label.upper(), "0"*24+"cdef12ab"):
            self.assertRaises(ValueError, validate, log, wrong)
        for bad in (log.replace("VXFRAME non-DSI rejected", ""), log.replace("VXFRAME mode preserved", ""),
                    log.replace("invalid rejected 5c3a9ce7", "invalid rejected f9d53695"),
                    log.replace("f9d53695", "5c3a9ce7"), log.replace("VXFRAME done", ""),
                    log + "vblank timer overrun", log + "VXFRAME done\n",
                    log.replace("linux,dummy-virt", "qcom,pineapple")):
            self.assertRaises(ValueError, validate, bad, label)

        from target.panel_split import receipt
        combined = log.replace("232 bytes", "331 bytes").replace(
            "[drm]", "VXPANEL matched port 1\n[drm]").replace("reboot:", "VXPANEL no device\nreboot:")
        self.assertEqual(receipt(combined, "selected", label, 331), result)
        late = combined.replace("VXPANEL matched port 1\n", "").replace(
            "VXFRAME done", "VXPANEL matched port 1\nVXFRAME done")
        self.assertRaises(ValueError, receipt, late, "selected", label, 331)
        self.assertRaises(ValueError, receipt, combined, "selected", label[:-1]+"0", 331)
        for case in ("unbound", "missing-secondary", "wrong-init", "driver-stall"):
            for bad in (combined, "[drm] Initialized vkms 1.0", "VXFRAME done"):
                self.assertRaises(ValueError, receipt, bad, case, label, 331)
            self.assertIsNone(receipt("VXPANEL rejected", case, label, 331))

    def test_embedded_frames(self):
        cases = record("panel-embedded")["cases"]
        frame = cases["selected"]["virtual_receipt"]
        first, second = frame["order"]
        self.assertNotEqual(first, second)
        self.assertEqual(frame["composed_crc32"], {k: reference(k) for k in (first, second)})
        self.assertTrue(frame["virtual_hardware"] and frame["mode_preserved"] and frame["invalid_preserved"])
        self.assertFalse(frame["physical_display_verified"] or frame["native_boot_verified"])
        for name, sample in cases.items():
            if name != "selected":
                self.assertIsNone(sample["virtual_receipt"])

    def test_measured_frames(self):
        report = record("vkms")
        first, second = report["order"]
        self.assertNotEqual(first, second)
        self.assertEqual(report["composed_crc32"], {k: reference(k) for k in (first, second)})
        self.assertTrue(report["atomic"] and report["mode_preserved"] and report["invalid_preserved"] and report["invalid_labels_rejected"])
        self.assertTrue(report["non_dsi_rejected"])
        self.assertTrue(report["virtual_hardware"] and report["powered_down"])
        self.assertFalse(report["physical_display_verified"] or report["native_boot_verified"])

    def test_scanout_bounds(self):
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        code = """
#include <assert.h>
#include "receipt_frame.h"
int main(void) {
    static uint32_t rows[3168][1456];
    unsigned pitch = sizeof(rows[0]);
    assert(!receipt_frame(rows, sizeof(rows)-1, pitch, 0));
    assert(!receipt_frame(rows, sizeof(rows), 0, 0));
    assert(!receipt_frame(rows, sizeof(rows), 5756, 0));
    assert(!receipt_frame(rows, sizeof(rows), pitch-1, 0));
    assert(!receipt_frame((char *)rows+1, sizeof(rows), pitch, 0));
    assert(receipt_frame(rows, sizeof(rows), pitch, 0x1234));
    for (unsigned y = 0; y < 3168; ++y) {
        assert(rows[y][1439] == 0x080e1b);
        for (unsigned x = 1440; x < 1456; ++x) assert(!rows[y][x]);
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "frame"
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", str(include), "-x", "c",
                            "-", "-o", str(binary)], input=code, text=True, check=True)
            subprocess.run([str(binary)], check=True)
