# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.panel_lab import order, validate


class PanelLab(unittest.TestCase):
    def test_early_rejection(self):
        text = """Linux version 6.1.174-velox-target test
Machine model: linux,dummy-virt
Load bootconfig: 232 bytes
Run /velox-init as init process
VXPANEL invalid selection
VXPANEL rejected
reboot: Power down
"""
        self.assertEqual(validate(text, [], "duplicate")["loaded"], 0)
        for bad in (text + "Kernel panic", text.replace("VXPANEL rejected", "VXPANEL no device"),
                    text + "VXPANEL load /panel.ko 0\n", text.replace("Power down", "Restarting system")):
            self.assertRaises(ValueError, validate, bad, [], "bare")

    def test_order(self):
        mods = {"msm_drm": dict(exported={}, required={"dsi": 1}),
                "link": dict(exported={"dsi": 1}, required={"clock": 2})}
        self.assertEqual(order(mods, mods, {"clock": 2}), ["link", "msm_drm"])
        self.assertRaises(ValueError, order, mods, mods, {})
        self.assertRaises(ValueError, order, mods, mods, {"clock": 2, "dsi": 1})
        self.assertRaises(ValueError, order, mods, set(mods) | {"dwc3_msm"}, {"clock": 2})

    def test_diskless_load(self):
        lab = record("panel-lab")
        build = record("panel-build")
        self.assertTrue(lab["virtual_hardware"])
        self.assertFalse(lab["physical_binding_verified"] or lab["display_verified"] or lab["native_boot_verified"])
        self.assertEqual(sorted(lab["load_order"]), build["target_modules"])
        self.assertEqual(lab["load_order"][-1], "msm_drm")
        for case in ("selected", "bare", "duplicate", "missing-provider"):
            result = lab["cases"][case]
            self.assertTrue(result["powered_down"])
            self.assertEqual(result["loaded"], build["target_module_count"] if case == "selected" else 0)
            self.assertEqual(result["registered"], 2 if case == "selected" else 0)
            self.assertEqual(result["parameter_matched"], case == "selected")
