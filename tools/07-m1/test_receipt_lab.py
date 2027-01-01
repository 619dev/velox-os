# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from rehearse import record
from target import receipt_lab


class ReceiptLab(unittest.TestCase):
    def test_timeout(self):
        start = "UDC configured busy[    2.000000][ T52] cdc_acm: ttyACM0: USB ACM device\n"
        end = "[    7.500000][ T63] usb 1-1: USB disconnect, device number 2"
        receipt_lab.check_timeout(start+end)
        for bad in (start, end, start*2+end, start+end.replace("7.500000", "7.499999"),
                    start+end.replace("7.500000", "12.000000")):
            self.assertRaises(ValueError, receipt_lab.check_timeout, bad)

    def test_cut_deadline(self):
        start = "[    2.000000][ T52] cdc_acm: ttyACM0: USB ACM device\n"
        end = "[    2.500000][ T63] usb 1-1: USB disconnect, device number 2\n"
        stop = "[    2.600000][ T1] VXLD scoped 0"
        receipt_lab.check_timeout(start+end+stop, disconnected=True)
        for bad in (start+end, start+end+stop*2, start+end+stop.replace("2.600", "3.600"),
                    start+end+stop.replace("2.600", "2.100")):
            self.assertRaises(ValueError, receipt_lab.check_timeout, bad, disconnected=True)

    def test_report(self):
        proof = record("receipt-lab")
        self.assertEqual(set(proof["cases"]), set(receipt_lab.CASES))
        self.assertEqual(proof["vendor_modules"], 81)
        for flag in ("virtual_hardware", "virtual_uart_relay"):
            self.assertIs(proof[flag], True)
        for flag in ("physical_handshake_verified", "adsp_started", "native_boot_verified", "usb_verified"):
            self.assertIs(proof[flag], False)
        for case, result in proof["cases"].items():
            role = "device" if case in receipt_lab.REJECTED or case == "delayed_status" else case
            expected = record("role-lab")["cases"][role]
            if case == "delayed_status":
                expected = dict(expected, port_before_device_role=True, status_delay_ms=250)
            if case.startswith("cut_"):
                expected = dict(expected, disconnected_before=case[4:].upper(), cleanup_within_one_second=True)
            accepted = case in ("device", "late", "delayed_status")
            exchange = {}
            if accepted:
                exchange = dict(run_matched=True, challenge_matched=True, ack_confirmed=True, close_sent=True,
                                close_accepted=True, release_sent=True)
            elif case in ("cut_ack", "missing_ack", "wrong_ack"):
                exchange = dict(rejected=True)
            elif case in ("cut_close", "missing_close", "wrong_close"):
                exchange = dict(rejected=True, ack_confirmed=True, close_sent=case == "wrong_close")
            elif case in ("cut_release", "missing_release", "wrong_release"):
                exchange = dict(rejected=True, ack_confirmed=True, close_sent=True,
                                close_accepted=True, release_sent=case == "wrong_release")
            self.assertEqual(result, dict(expected, exchange=exchange, usb_closed=accepted, consumers_quiescent=True))

    @patch.object(receipt_lab.role_lab, "verify", return_value={})
    def test_lifetime(self, roles):
        before = ["VXLD running", "VXROLE 2 1 1 1"]
        after = ["VXQUIET consumers gone", "VXLD scoped 0", "VXCH removed", "VXRP stop", "VXLD offline"]
        events = ["PHY /cdc-acm.ko errno=0", "PHY /dummy_hcd.ko errno=0",
                  "new high-speed USB device number 2 using dummy_hcd", "UDC configured busy",
                  "ttyACM0: USB ACM device", "ACM endpoint verified", "USB close confirmed",
                  "USB disconnect, device number 2", "UDC released", "VXUSB live acm verified"]
        log = "\n".join(before + events + after)
        self.assertTrue(receipt_lab.verify(log, "late")["usb_closed"])
        roles.assert_called_once_with("\n".join(before + events[2:] + after), "late")
        held = ["VXCH status held", "VXWAIT port without device role", "VXCH command 18", "VXSW role 2"]
        delayed = "\n".join(held + [log])
        self.assertTrue(receipt_lab.verify(delayed, "delayed_status")["port_before_device_role"])
        for event in held:
            self.assertRaises(ValueError, receipt_lab.verify, delayed.replace(event, ""), "delayed_status")
        for event in events + after + before:
            with self.subTest(event=event), self.assertRaises(ValueError):
                receipt_lab.verify(log.replace(event, ""), "device")
        for bad in (log+"\nVX1 READY ", log+"\nVXQUIET consumers gone", log+"\nUDC released", log+"\nVXCH removed",
                    "\n".join(before + events[:-2] + after[:1] + events[-2:] + after[1:]),
                    "\n".join(before + events + [after[1], after[0]] + after[2:])):
            self.assertRaises(ValueError, receipt_lab.verify, bad, "device")
        self.assertRaises(ValueError, receipt_lab.verify, log, "wrong_close")
        self.assertRaises(ValueError, receipt_lab.verify, log, "power")
        skip = "\n".join(before + ["VXUSB role unavailable"] + after)
        self.assertFalse(receipt_lab.verify(skip, "power")["usb_closed"])
        self.assertRaises(ValueError, receipt_lab.verify, skip+"\nUDC configured busy", "power")
