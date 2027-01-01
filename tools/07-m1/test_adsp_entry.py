# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from rehearse import record
from target.adsp_embedded import space
from target.adsp_entry import verify
from target.entry_ram import inert_archive


class AdspEntry(unittest.TestCase):
    def test_overlay(self):
        size = record("boot-overlay")["generic_unpacked_bytes"]
        init = record("modified-init")["init_bytes"]
        raw = inert_archive(size, init, damaged_firmware=True)
        self.assertEqual(len(raw), size)
        self.assertEqual(raw.count(b"lib/firmware/adsp.b41\0"), 1)
        self.assertNotIn(b"lib/firmware/", inert_archive(size, init))

    @patch("target.adsp_entry.record", record)
    def test_sequence(self):
        start = ["psci: PSCIv1.1 detected in firmware.", "CPU: All CPU(s) started at EL2",
                 "Protected nVHE mode initialized successfully", "Run /velox-init as init process"]
        modules = ["PHY /lib/modules/"+name+".ko errno=0" for name in record("adsp-preflight")["order"]]
        for damaged in (False, True):
            mode = "damaged-firmware" if damaged else "board"
            reason = "reject ADSP firmware" if damaged else "reject ADSP suppliers"
            gate = (["VXFW reject adsp.b41 -22", "PHY /adsp_guard.ko errno=22"] if damaged else
                    ["VXFW matched 56", "PHY /adsp_guard.ko errno=0"])
            end = ([] if damaged else modules) + ["VELOX07 waffle pid1 "+reason+" run=t",
                                                  "VELOX07 "+reason, "reboot: Power down"]
            def check(events):
                return verify("\n".join(start + events + end), "t", mode, reason)
            self.assertEqual(check(gate)["vendor_modules"], 0 if damaged else 34)
            for wrong in ([], gate[::-1], gate*2, modules[:1]+gate, gate+modules[:1],
                          gate+["Unknown symbol"], gate+["VXFW matched 56"]):
                self.assertRaises(ValueError, check, wrong)

    def test_report(self):
        proof = record("adsp-entry")
        self.assertTrue(proof["virtual_hardware"])
        for key in ("image_exported", "native_boot_verified", "physical_usb_verified", "adsp_started"):
            self.assertIs(proof[key], False)
        self.assertEqual(proof["archive"]["files"], 56)
        margins = space(proof["transport"]["runtime_bytes"], record("initrd-range"))
        self.assertEqual(proof["headroom_bytes"], margins)
        self.assertGreater(min(margins.values()), 0)
        cases = proof["cases"]
        self.assertEqual(len(cases), 10)
        self.assertEqual(cases["board"]["vendor_modules"], 34)
        self.assertEqual(cases["silent"]["outcome"], "reject ADSP suppliers")
        self.assertEqual(cases["damaged-firmware"]["outcome"], "reject ADSP firmware")
        for name, case in cases.items():
            self.assertEqual(case["qmp_reason"], "guest-shutdown")
            self.assertTrue(case["terminal_psci_smc"])
            if name not in ("board", "silent"):
                self.assertEqual(case["vendor_modules"], 0)
