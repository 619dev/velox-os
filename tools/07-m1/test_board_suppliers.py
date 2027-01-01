# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from acm.board_check import supplier_events
from rehearse import record
from target.phy import CONTROLLER, MODULES, PROVIDERS, SUPPLIERS
from target.stages import CHECKS, plan


class BoardSuppliers(unittest.TestCase):
    def setUp(self):
        early = plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER)
        self.steps = [f"PHY /lib/modules/{m}.ko errno=0" for m in early]
        self.steps.extend("WAIT " + k for k in CHECKS)
        self.steps.extend(["ACM controller absent", "ACM partial setup released", "ACM port 0 unbound released", "ACM port 0 reused released"])

    def test_measured_layout(self):
        report = record("board-suppliers")
        self.assertTrue(report["supplier_overlay"])
        self.assertFalse(report["native_boot_verified"])
        self.assertFalse(report["physical_usb_verified"])
        steps, result = supplier_events("\r\n".join(self.steps), "board")
        self.assertEqual(steps, self.steps)
        self.assertEqual(report["cases"]["board"], dict(result, receipt_sent=False,
                                                       outcome="stopped before charger"))

    def test_stop_conditions(self):
        for mode in ("wrong-slot", "storage", "wrong-model"):
            case = record("board-suppliers")["cases"][mode]
            self.assertFalse(case["receipt_sent"])
            self.assertEqual(case["loaded"], 0)
            self.assertFalse(case["partial_cleanup"])
            self.assertEqual(case["unbound_acm_cycles"], 0)
            with self.assertRaises(ValueError):
                supplier_events(self.steps[-1], mode)
            with self.assertRaises(ValueError):
                supplier_events(self.steps[0], mode)

    def test_acm_cleanup(self):
        for i in range(1, 5):
            bad = self.steps.copy()
            del bad[-i]
            with self.assertRaises(ValueError):
                supplier_events("\n".join(bad), "board")
        with self.assertRaises(ValueError):
            supplier_events("\n".join(self.steps[:-3] + self.steps[-3:][::-1]), "board")

    def test_no_late_activity(self):
        for extra in ("PHY /lib/modules/oplus_chg_v2.ko errno=0", "kernel_fw_update_init",
                      "board checks complete", "Unknown symbol", "Restarting system", "WAIT pdc"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                supplier_events("\n".join(self.steps + [extra]), "board")

    def test_incomplete_or_reordered(self):
        for bad in (self.steps[:-1], self.steps[1:], self.steps[1::-1] + self.steps[2:],
                    [self.steps[0].replace("errno=0", "errno=2")] + self.steps[1:]):
            with self.assertRaises(ValueError):
                supplier_events("\n".join(bad), "board")

    def test_reject_late_module_in_manifest(self):
        baseline = record("phy")
        baseline["early_order"][0] = "oplus_chg_v2"
        with patch("acm.board_check.json.loads", return_value=baseline), self.assertRaises(ValueError):
            supplier_events("", "wrong-slot")
