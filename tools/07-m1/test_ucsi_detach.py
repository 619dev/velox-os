# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.receipt_lab import verify_detach
from target.role_lab import classify
from test_role_lab import trace


class UcsiDetach(unittest.TestCase):
    def test_notification_lifetime(self):
        for drain in (True, False):
            modules = ["dwc3_msm", "wcd_usbss_i2c", "oplus_chg_v2"] if drain else []
            events = ["VXUSB role unavailable",
                      *["VXDET removing "+m for m in modules+["ucsi_glink"]],
                      "VXCH command 5", "VXDET notifications disabled",
                      "VXDET removed while running", "VXQUIET consumers gone"]
            log = "\n".join(events)
            verify_detach(log, drain)
            for i in range(len(events)):
                with self.subTest(i=i, drain=drain), self.assertRaises(ValueError):
                    verify_detach("\n".join(events[:i]+events[i+1:]), drain)
            for bad in (log+"\nVXCH command 6", log+"\nVXDET notifications disabled",
                        log.replace("command 5", "command 6"),
                        log.replace("VXDET removing ucsi_glink", "VXDET removing adsp_loader_dlkm")):
                self.assertRaises(ValueError, verify_detach, bad, drain)
            self.assertRaises(ValueError, verify_detach, log, not drain)

    def test_no_residual_ports(self):
        for case in ("device", "late", "host", "missing", "unplugged", "power"):
            original = trace(case)
            clean = original.partition("VXSN after")[0]+"VXSN after 1 0 0 0 1"
            self.assertEqual(classify(clean, case, detached=True), classify(original, case))
            self.assertRaises(ValueError, classify, original, case, detached=True)
            self.assertRaises(ValueError, classify, clean, case)

    def test_refused_disable(self):
        from unittest.mock import patch
        from target import receipt_lab
        with patch.object(receipt_lab.loader_lab, "check_worker"), patch.object(
                receipt_lab.loader_lab, "modules", return_value=[]):
            lines = ["PHY /remote_fixture.ko errno=0", "VXLD scoped 1", "VXRP load",
                     "VXRP start", "VXCH created", "VXSN active 1 1 1 1 0", "VXROLE 0 1 1 1",
                     "VXUSB role unavailable", "VXDET removing ucsi_glink",
                     "VXDET notifications refused", "for client ucsi, rc=-107",
                     "UCSI: ucsi_qti_glink_write: Error in sending message rc=-107",
                     "VXDET stop withheld", "reboot: Power down"]
            log = "\n".join(lines)
            self.assertFalse(receipt_lab.verify_refusal(log, False)["stop_requested"])
            for event in lines:
                self.assertRaises(ValueError, receipt_lab.verify_refusal, log.replace(event, ""), False)
            for event in ("VXLD scoped 0", "VXRP stop", "VXCH removed", "VXDET notifications disabled",
                          "Kernel panic", "VXLD offline"):
                self.assertRaises(ValueError, receipt_lab.verify_refusal, log+"\n"+event, False)

    def test_reports(self):
        from target.receipt_lab import DETACH_CASES, DRAIN_ORDER
        baseline = record("receipt-lab")["cases"]
        for name, full in (("detach-lab", False), ("drain-lab", True)):
            report = record(name)
            self.assertTrue(report["virtual_hardware"])
            for flag in ("physical_unbind_verified", "native_boot_verified", "usb_verified",
                         "physical_handshake_verified", "adsp_started"):
                self.assertIs(report[flag], False)
            self.assertEqual(report["vendor_modules"], 91 if full else 81)
            self.assertEqual(report["removal_order"], (DRAIN_ORDER if full else []) + ["ucsi_glink"])
            self.assertEqual(set(report["cases"]), set(DETACH_CASES))
            for case, result in report["cases"].items():
                if case == "refused":
                    expected = dict(stop_requested=False, notifications_disabled=False,
                                    ucsi_removed=True, final_state="running at last check",
                                    usb_closed=False, terminal_psci_smc=True,
                                    qmp_reason="guest-shutdown", exchange={})
                else:
                    expected = dict(baseline[case], ucsi_removed=True, notifications_disabled=True,
                                    stop_requested=True)
                if full:
                    expected.update(missing_charger_topics=3, feedback_null=True)
                self.assertEqual(result, expected, (name, case))
