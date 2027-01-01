# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.panel_deps import BLOCKED, closure


def node(required, exported):
    return dict(required=required, exported=exported)


class PanelImports(unittest.TestCase):
    def test_indirect_supplier_and_bad_versions(self):
        modules = {"msm_drm": node({"link": 1}, {}), "switch": node({"notify": 2}, {"link": 1}),
                   "oplus_chg_v2": node({"core": 3}, {"notify": 2}), "unused": node({}, {})}
        used, refs = closure(modules, {"core": 3})
        self.assertEqual(used & BLOCKED, {"oplus_chg_v2"})
        self.assertNotIn("unused", used)
        self.assertEqual(refs, dict(kernel=1, peer=2))
        for broken in ({}, {"core": 4}, {"core": 3, "link": 1}):
            self.assertRaises(ValueError, closure, modules, broken)
        modules["unused"]["exported"]["notify"] = 2
        self.assertRaises(ValueError, closure, modules, {"core": 3})

    def test_project_provider(self):
        from target.panel_deps import project_provider
        modules = {"msm_drm": node({"is_project": 1}, {}),
                   "oplus_bsp_boot_projectinfo": node({"qcom_smem_get": 2}, {"is_project": 1}),
                   "smem": node({}, {"qcom_smem_get": 2})}
        project_provider(modules)
        for module in modules.values():
            for symbols in module.values():
                for key, value in list(symbols.items()):
                    symbols.pop(key)
                    self.assertRaises(ValueError, project_provider, modules)
                    symbols[key] = value+1
                    self.assertRaises(ValueError, project_provider, modules)
                    symbols[key] = value

    def test_panel_build(self):
        report = record("panel-build")
        live = record("display-status")
        self.assertEqual(report["panel"], live["module_panel"])
        self.assertNotEqual(report["panel"], report["default"])
        self.assertIn("x".join(map(str, report["resolution"])), live["connectors"][0]["modes"])
        self.assertEqual(report["target_module_count"], len(set(report["target_modules"])))
        self.assertLess(report["target_module_count"], report["stock_module_count"])
        self.assertLess(report["target_imports"], report["stock_imports"])
        self.assertFalse(BLOCKED.intersection(report["target_modules"]))
        self.assertIn("msm_drm", report["target_modules"])
        self.assertFalse(report["driver_loaded"] or report["display_verified"] or report["native_boot_verified"])
