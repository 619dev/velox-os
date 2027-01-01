# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from acm.board_check import usb_events
from rehearse import record


class StrictUsb(unittest.TestCase):
    def test_no_publication_before_approval(self):
        self.assertEqual(usb_events("", False, False), [])
        for event in ("PHY /cdc-acm.ko errno=0", "UDC configured busy", "dummy_hcd", "ttyACM0"):
            with self.assertRaises(ValueError):
                usb_events(event, False, False)

    def test_configured_interval(self):
        lines = ["PHY /cdc-acm.ko errno=0", "PHY /dummy_hcd.ko errno=0",
                 "new high-speed USB device number 2 using dummy_hcd", "UDC configured busy",
                 "ttyACM0: USB ACM device", "ACM endpoint verified", "USB close confirmed", "USB disconnect, device number 2", "UDC released",
                 "VXUSB live acm verified"]
        required = lines[:3] + lines[4:]
        self.assertEqual(usb_events("\n".join(lines), True, False), required)
        for bad in (required, lines + [lines[3]], required + [lines[3]], lines + ["WARNING:"],
                    lines + ["Unknown symbol"], lines + [lines[-1]], lines[1:]):
            with self.assertRaises(ValueError):
                usb_events("\n".join(bad), True, False)

    def test_outcomes(self):
        report = record("strict-usb")
        self.assertTrue(report["strict_usb"])
        self.assertFalse(report["physical_usb_verified"])
        self.assertFalse(report["native_boot_verified"])
        cases = report["cases"]
        rejected = {"wrong-slot", "storage", "wrong-model"}
        self.assertEqual(set(cases), rejected | {"board", "wrong-ack", "missing-ack", "wrong-return",
                                                "wrong-open", "missing-open", "wrong-close", "missing-close", "wrong-release", "missing-release"})
        for mode, case in cases.items():
            self.assertEqual(case["virtual_usb_enumerated"], mode not in rejected)
            self.assertEqual(case["endpoint_verified"], mode not in rejected)
            self.assertEqual(case["descriptor_matched"], mode not in rejected)
            self.assertEqual(case["open_confirmed"], mode not in rejected | {"wrong-open", "missing-open"})
            self.assertEqual(case["udc_released"], mode not in rejected)
            self.assertEqual(case.get("ack_confirmed", False), mode in ("board", "wrong-return", "wrong-close", "missing-close", "wrong-release", "missing-release"))
            self.assertEqual(case.get("close_accepted", False),
                             mode in ("board", "wrong-return", "wrong-release", "missing-release"))
            self.assertEqual(case.get("release_sent", False), mode in ("board", "wrong-return", "wrong-release"))
            self.assertEqual(case["close_confirmed"], mode in ("board", "wrong-return"))
            self.assertEqual(case["qmp_reason"], "guest-reset" if mode == "board" else "guest-shutdown")
            self.assertTrue(case["terminal_psci_smc"])
