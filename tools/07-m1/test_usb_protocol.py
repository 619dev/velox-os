import struct
import unittest

from rehearse import record
from target.usb_protocol import audit, blocks, constant, drivers, handoff


class ProtocolTests(unittest.TestCase):
    def test_halfword_order_and_register(self):
        values = [0x1234, 0x5678, 0x90ab, 0xcdef]
        sites = [0, 4, 8, 12]
        ops = [(0xf2800000 if i else 0xd2800000) | i << 21 | value << 5 | 9
               for i, value in enumerate(values)]
        pe = struct.pack("<4I", *ops)
        self.assertEqual(constant(pe, 9, sites), 0xcdef90ab56781234)
        self.assertRaises(ValueError, constant, pe, 10, sites)
        self.assertRaises(ValueError, constant, pe, 9, sites[::-1])
        self.assertRaises(ValueError, constant, pe, 9, sites[:-1])
        self.assertRaises(ValueError, blocks, pe, {0: ops[::-1]})

    def test_unreviewed_inputs(self):
        self.assertRaises(ValueError, drivers, b"other")
        self.assertRaises(ValueError, audit, b"", b"")

    def test_send_status_does_not_gate_launch_call(self):
        error = 1 << 63
        for send in (0, 1, error-1, error, 2*error-1):
            for tx, rx in ((0, 0), (error, None), (0, error)):
                result = handoff(send, tx, rx)
                self.assertEqual(result["send_error"], send >= error)
                self.assertEqual(result["release_calls"], ["tx"] if tx else ["tx", "rx"])
                self.assertTrue(result["boot_linux_call"])
        for bad in (True, None, -1, 1 << 64):
            self.assertRaises(ValueError, handoff, bad, 0, 0)
        self.assertRaises(ValueError, handoff, 0, error, 0)

    def test_report_scope(self):
        report = record("usb-protocol")
        self.assertTrue(report["protocol_ids_matched"])
        self.assertEqual(report["send_failure"], handoff(1 << 63, 0, 0))
        self.assertEqual((report["reply_endpoint"], report["reply_bytes"]), (129, 4))
        for key in ("release_success_proves_list_match", "runtime_binding_verified",
                    "transfer_complete_before_release_verified", "native_boot_verified"):
            self.assertFalse(report[key])
