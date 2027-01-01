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

    def test_supplier_bindings(self):
        from target.panel_resources import prerequisites, DISPCC, PRIMARY, SECONDARY
        audit = record("panel-resources")
        pins, board = record("crdroid-pins"), record("crdroid-bindings")
        self.assertFalse(audit["physical_binding_verified"])
        self.assertEqual(len(audit["candidates"]), 33)
        for key in ("vddio", "vci", "vdd", "px_v18r"):
            self.assertEqual(audit["routes"][PRIMARY][key+"-supply"],
                             audit["routes"][SECONDARY][key+"-supply"])
        checks = prerequisites(audit["candidates"], pins, board)
        self.assertEqual([row[0] for row in checks], ["pdc", "tlmm", "gcc", "smmu", "dispcc"])
        audit["candidates"][DISPCC]["module"] = "gcc_pineapple"
        self.assertRaises(ValueError, prerequisites, audit["candidates"], pins, board)

    def test_supplier_replay(self):
        audit = record("panel-resources")
        lab = record("panel-suppliers")
        self.assertEqual(audit["references"], {"kernel": 3330, "peer": 329})
        self.assertCountEqual(lab["load_order"], record("panel-lab")["load_order"] + audit["extra_modules"])
        self.assertEqual(lab["load_order"][-1], "msm_drm")
        self.assertEqual(lab["cases"]["selected"]["loaded"], 65)
        self.assertEqual(lab["cases"]["selected"]["registered"], 2)
        stopped = lab["cases"]["unbound"]
        self.assertEqual(stopped["loaded"], 64)
        self.assertEqual(stopped["registered"], 0)
        self.assertTrue(stopped["powered_down"])
        self.assertFalse(lab["physical_binding_verified"] or lab["native_boot_verified"] or lab["display_verified"])

    def test_paired_selectors(self):
        from target.panel_lab import REJECT, sample
        for name in ("panel-lab", "panel-suppliers"):
            lab = record(name)
            self.assertEqual(lab["synthetic_selectors"], sample(record("panel-modes")))
            for case in REJECT:
                self.assertEqual(lab["cases"][case]["loaded"], 0)
            for case, result in lab["cases"].items():
                self.assertEqual(result["secondary_matched"], case == "selected")
                self.assertEqual(result["parameter_matched"], case == "selected")
                self.assertTrue(result["powered_down"])
