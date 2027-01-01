# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import Mock

from rehearse import record
from target.adsp_route import (ADSP, CHANNEL, EDGE, EXTRA, FIRMWARE, IPCC,
                               LOADER, PMIC, SMP, check_order, route)


class ADSPRoute(unittest.TestCase):
    def test_virtual_stop(self):
        report = record("adsp-route")
        self.assertEqual(report["additions"], list(EXTRA))
        self.assertEqual(report["missing_in_vendor_ramdisk"], list(FIRMWARE))
        self.assertEqual((report["loaded"], report["missing_checks"]), (81, 15))
        self.assertEqual(report["result"], "VELOX07 stopped before charger")
        self.assertEqual(report["qmp_reason"], "guest-shutdown")
        self.assertTrue(report["terminal_psci_smc"])
        for key in ("adsp_started", "physical_usb_verified", "native_boot_verified"):
            self.assertIs(report[key], False)

    def test_order(self):
        early = tuple("base"+str(i) for i in range(65))
        mods = {k.replace("-", "_"): dict(required={}, exported={}) for k in early+EXTRA}
        mods["qcom_q6v5_pas"]["required"]["test"] = 1
        mods["qcom_q6v5"]["exported"]["test"] = 1
        self.assertEqual(check_order({}, mods, early, EXTRA)["peer"], 1)
        for bad in (EXTRA[::-1], EXTRA[:-1]+EXTRA[:1], EXTRA[:-1]+("oplus_chg_v2",)):
            self.assertRaises(ValueError, check_order, {}, mods, early, bad)

    def test_channel_and_interrupts(self):
        endpoint = EDGE+"/qcom,pmic_glink_rpmsg"
        t = Mock()
        t.node.side_effect = t.path.side_effect = lambda p: p
        t.status.return_value = ["ok"]
        t.nodes.return_value = [endpoint, "other"]
        props = {(PMIC+"/qcom,ucsi", "compatible"): ["qcom,ucsi-glink"],
                 (PMIC, "qcom,pmic-glink-channel"): [CHANNEL],
                 (PMIC, "qcom,subsys-name"): ["lpass"], (EDGE, "qcom,glink-label"): ["lpass"],
                 (EDGE, "transport"): ["smem"], (endpoint, "qcom,glink-channels"): [CHANNEL],
                 (ADSP, "compatible"): ["qcom,pineapple-adsp-pas"],
                 (LOADER, "compatible"): ["qcom,adsp-loader"]}
        t.strings.side_effect = lambda p, k: props.get((p, k), [])
        t.resolve.side_effect = lambda p, k, n: [ADSP if p == LOADER else IPCC]
        t.cells.side_effect = lambda p, k: {IPCC: [4], EDGE: [4, 3, 0], SMP: [4, 3, 2]}[p]
        self.assertEqual(route(t), record("adsp-route")["route"])
        props["other", "qcom,glink-channels"] = [CHANNEL]
        self.assertRaises(ValueError, route, t)
        del props["other", "qcom,glink-channels"]
        t.cells.side_effect = lambda p, k: [4] if p == IPCC else [4, 3, 0]
        self.assertRaises(ValueError, route, t)
