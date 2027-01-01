# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.exit_audit import analyze


def driver(exports, imports, init=True, exit=True):
    return dict(init=init, exit=exit, exported=exports, required=imports)


class ExitAudit(unittest.TestCase):
    def test_retained_providers(self):
        modules = {"library": driver(["a"], [], False, False),
                   "bus": driver(["b"], ["a", "kernel"]),
                   "permanent": driver(["c"], ["b"], True, False),
                   "client": driver([], ["b", "c"]),
                   "unused": driver([], [], False, False)}
        self.assertEqual(analyze(list(modules), modules),
                         (["permanent"], ["bus", "library", "permanent"],
                          {"library": ["bus"], "bus": ["permanent", "client"],
                           "permanent": ["client"], "client": [], "unused": []}))
        self.assertRaises(ValueError, analyze, list(reversed(modules)), modules)
        modules["unused"]["exported"] = ["a"]
        self.assertRaises(ValueError, analyze, list(modules), modules)

    def test_vendor_graph(self):
        proof = record("exit-audit")
        self.assertEqual(proof["modules"], 91)
        self.assertFalse(proof["runtime_removal_verified"] or proof["adsp_stop_verified"])
        order = [k.replace("-", "_") for k in record("adsp-usb")["order"]]
        fixed = set(proof["no_exit_after_init"])
        retained = set(proof["retained_by_symbol_or_init"])
        self.assertEqual((len(fixed), len(retained)), (13, 34))
        self.assertTrue(fixed < retained < set(order))
        self.assertEqual(retained.intersection(order[81:]), {"device_info"})
        drivers = proof["drivers"]
        self.assertEqual(set(drivers), set(order[80:]) | {"pmic_glink", "ucsi_glink"})
        for key, driver in drivers.items():
            self.assertTrue(driver["init"])
            self.assertEqual(driver["exit"], key != "device_info")
            for user in driver["users"]:
                self.assertLess(order.index(key), order.index(user))
        self.assertEqual(drivers["pmic_glink"]["users"], ["ucsi_glink", "oplus_chg_v2"])
        self.assertEqual(drivers["ucsi_glink"]["users"], ["wcd_usbss_i2c"])
        self.assertEqual(drivers["oplus_chg_v2"]["users"], ["wcd_usbss_i2c"])
        self.assertEqual(drivers["wcd_usbss_i2c"]["users"], ["dwc3_msm"])
        self.assertEqual(drivers["adsp_loader_dlkm"]["direct_calls"]["adsp_loader_remove"],
                         ["rproc_shutdown"])
        self.assertEqual(drivers["ucsi_glink"]["direct_calls"]["ucsi_remove"],
                         ["cancel_work_sync"]*3 + ["ucsi_unregister", "ucsi_destroy",
                                                  "pmic_glink_unregister_client"])
        self.assertIn("unregister_ucsi_glink_notifier",
                      drivers["wcd_usbss_i2c"]["direct_calls"]["wcd_usbss_remove"])
        self.assertIn("usb_role_switch_unregister",
                      drivers["dwc3_msm"]["direct_calls"]["dwc3_msm_remove"])
