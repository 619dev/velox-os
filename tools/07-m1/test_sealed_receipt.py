# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target import entry_files, loader_lab, sealed_receipt


class SealedReceipt(unittest.TestCase):
    def test_isolation(self):
        board = entry_files.paths()
        guest = entry_files.paths(fixture=True)
        self.assertEqual(guest[:94], board)
        self.assertEqual(guest[94:], ["/remote_fixture.ko", "/dummy_hcd.ko", "/cdc-acm.ko"])
        self.assertEqual(len(set(guest)), 97)
        self.assertRaises(ValueError, entry_files.render, {name: b"file" for name in board}, fixture=True)

    def test_order(self):
        before = ["psci: PSCIv1.1 detected in firmware.", "CPU: All CPU(s) started at EL2",
                  "Protected nVHE mode initialized successfully", "VXFILES matched 97",
                  "Run /velox-init as init process", loader_lab.READY]
        after = ["VXFW matched 56", "PHY /adsp_guard.ko errno=0", "PHY /remote_fixture.ko errno=0"]
        log = "\n".join(before+after+["reboot: Power down"])
        sealed_receipt.check_gate(log)
        for bad in (log.replace("97", "94"), log.replace("errno=0", "errno=1"),
                    log.replace("VXFW matched 56", "VXFW matched 56\nVXFW matched 56"),
                    log.replace(loader_lab.READY+"\n"+after[0], after[0]+"\n"+loader_lab.READY)):
            self.assertRaises(ValueError, sealed_receipt.check_gate, bad)
        damaged = "\n".join(before+["VXFW reject adsp.b41 -74", "PHY /adsp_guard.ko errno=74", "reboot: Power down"])
        sealed_receipt.check_gate(damaged, True)
        self.assertRaises(ValueError, sealed_receipt.check_gate, damaged+"\n"+after[-1], True)

    def test_proof(self):
        proof = record("sealed-receipt")
        self.assertEqual(proof["verified_files"], 97)
        self.assertEqual(proof["archive"]["files"], 56)
        self.assertTrue(proof["virtual_hardware"] and proof["virtual_uart_relay"])
        for key in ("external_test_init", "native_boot_verified", "physical_handshake_verified",
                    "adsp_started", "image_exported"):
            self.assertIs(proof[key], False)
        cases = proof["cases"]
        self.assertEqual(set(cases), set(sealed_receipt.CASES) | set(sealed_receipt.REPLACED))
        self.assertEqual(proof["unchanged_initrd_cases"], list(sealed_receipt.CASES))
        for name, evidence in cases.items():
            self.assertEqual(evidence["qmp_reason"], "guest-shutdown")
            self.assertTrue(evidence["terminal_psci_smc"])
            if name in sealed_receipt.REPLACED:
                self.assertEqual(evidence["vendor_modules"], 0)
                self.assertEqual(evidence["pid1_executed"], name == "changed-firmware")
                self.assertEqual(evidence["exchange"], {})
            else:
                self.assertTrue(evidence["worker_handoff"])
                exchange = evidence["exchange"]
                if name == "device":
                    self.assertEqual(exchange, dict(run_matched=True, challenge_matched=True, ack_confirmed=True,
                                                    close_sent=True, close_accepted=True, release_sent=True))
                else:
                    self.assertTrue(exchange["rejected"])
                    self.assertFalse(exchange.get("release_sent"))
                self.assertEqual(evidence["usb_closed"], name == "device")
                self.assertEqual(evidence["driver_result"], "write acknowledged")
                self.assertTrue(evidence["consumers_quiescent"] and evidence["rx_drained"])
                self.assertEqual(evidence["final_state"], "offline")
