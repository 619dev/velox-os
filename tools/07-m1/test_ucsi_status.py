# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target import loader_lab, pmic_drain, receipt_lab, ucsi_status


class UcsiStatus(unittest.TestCase):
    def test_profile(self):
        original = loader_lab.modules()
        drivers = loader_lab.modules(True)
        i = original.index("/lib/modules/ucsi_glink.ko")
        j = original.index("/lib/modules/pmic_glink.ko")
        self.assertLess(j, i)
        original[j:j+1] = ["/velox_ucsi_status.ko", "/pmic_glink.ko"]
        original[i+1] = "/ucsi_glink.ko"
        self.assertRaises(ValueError, pmic_drain.patch, b"unknown source")
        self.assertEqual(drivers, original)
        self.assertRaises(ValueError, ucsi_status.patch, b"unknown source")

    def test_interrupted_console_line(self):
        module = "PHY /lib/modules/oplus_chg_v2.ko errno=0"
        kernel = "[    3.882300][   T54] VXCH command 4"
        log = module+kernel+"\n\n"
        self.assertEqual(receipt_lab.split_console(log), module+"\n"+kernel+"\n")
        for bad in (log[:-1], log.replace("errno=0", "errno=1"), log.replace("VXCH", "VXRX")):
            self.assertEqual(receipt_lab.split_console(bad), bad)

    def test_rx_barrier(self):
        start = "VXDET removing ucsi_glink\n"
        end = "VXOBS write acknowledged\n"
        events = ["VXRX "+k+"\n" for k in ("callback begin", "draining", "callback end", "drained")]
        log = start + "".join(events) + end
        self.assertTrue(receipt_lab.rx_overlap(log, "device"))
        for event in events:
            for bad in (log.replace(event, ""), log.replace(event, event*2),
                        log.replace(event, "")+event):
                self.assertRaises(ValueError, receipt_lab.rx_overlap, bad, "device")
        for case in ("no_ack", "refused"):
            self.assertRaises(ValueError, receipt_lab.rx_overlap, log, case)
            self.assertFalse(receipt_lab.rx_overlap(start+events[1]+events[3]+"VXOBS timeout\n", case))

    def test_confirmations(self):
        for case, outcome in (("rebind", "stale"), ("refused", "refused"), ("device", "write acknowledged")):
            marker = "VXOBS "+outcome+"\n"
            self.assertEqual(receipt_lab.observer_result(marker, case), outcome)
            for bad in (marker*2, marker.rstrip(), "VXOBS timeout\n", "VXDET notifications disabled\n"):
                self.assertRaises(ValueError, receipt_lab.observer_result, bad, case)

    def test_timeout(self):
        log = ("[    4.123456][    T1] VXDET write accepted without ack\n"
               "[    9.123456][    T1] UCSI: ucsi_qti_glink_write: timed out\nVXOBS timeout\n")
        self.assertEqual(receipt_lab.observer_result(log, "no_ack"), "timeout")
        for bad in (log.replace("9.123456", "4.123457"), log.replace("T1", "T2"),
                    log.replace("9.123456", "11.123456"), log.replace("VXOBS timeout", "VXOBS refused")):
            self.assertRaises(ValueError, receipt_lab.observer_result, bad, "no_ack")

    def test_rebind_order(self):
        events = ["VXRP start", "VXCH created", "VXSN active", "VXDET notifications disabled",
                  "VXCH removed", "VXCH created", "VXCH reprobe 0", "VXRX drained",
                  "VXOBS stale", "VXDET stop withheld"]
        log = "\n".join(events)+"\n"
        receipt_lab.check_rebind(log)
        for bad in (log.replace("reprobe 0", "reprobe -1"), log.replace("stale", "write acknowledged"),
                    log.replace("VXCH removed", "VXCH removed\nVXCH removed"),
                    log.replace("VXCH reprobe 0\nVXRX drained", "VXRX drained\nVXCH reprobe 0")):
            self.assertRaises(ValueError, receipt_lab.check_rebind, bad)
        for i in range(len(events)):
            self.assertRaises(ValueError, receipt_lab.check_rebind, "\n".join(events[:i]+events[i+1:])+"\n")

    def test_report(self):
        proof = record("ucsi-observer")
        self.assertEqual(proof["vendor_modules"], 89)
        self.assertEqual(proof["diagnostic_modules"], ["pmic_glink.ko", "velox_ucsi_status.ko", "ucsi_glink.ko"])
        self.assertTrue(proof["virtual_hardware"] and proof["independent_driver_result"])
        for flag in ("physical_ack_verified", "physical_unbind_verified", "adsp_started",
                     "native_boot_verified", "physical_handshake_verified", "usb_verified"):
            self.assertIs(proof[flag], False)
        baseline = record("drain-lab")
        self.assertEqual(proof["removal_order"], baseline["removal_order"])
        self.assertEqual(set(proof["cases"]), set(baseline["cases"]) | {"no_ack", "rebind"})
        for case, result in proof["cases"].items():
            if case == "rebind":
                self.assertEqual(result, dict(baseline["cases"]["refused"], driver_result="stale",
                                              rx_drained=True, callback_overlap=True, endpoint_rebound=True,
                                              notifications_disabled=True))
                continue
            expected = baseline["cases"]["refused" if case == "no_ack" else case]
            status = {"no_ack": "timeout", "refused": "refused"}.get(case, "write acknowledged")
            self.assertEqual(result, dict(expected, driver_result=status, rx_drained=True,
                                          callback_overlap=status == "write acknowledged"))
