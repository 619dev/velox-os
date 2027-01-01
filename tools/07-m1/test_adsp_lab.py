# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest
import zlib

from rehearse import record
from target.adsp_lab import CASES, DRIVERS, layout, validate


class AdspLab(unittest.TestCase):
    def test_sentinel_and_zero_fill(self):
        header = bytes(52+32)
        header += struct.pack("<8I", 1, 0, 0, 102, 2, 4, 0, 0)
        header += struct.pack("<8I", 1, 0, 0, 107, 0, 1, 0, 0) + bytes(32)
        parts = {"a.b00": header, "a.b01": b"ok"}
        self.assertEqual(layout(parts, "a", 100, 8),
                         (["a.mdt", "a.b01"], zlib.crc32(b"\xa5\xa5ok\0\0\xa5\0")))
        self.assertRaises(ValueError, layout, parts, "a", 100, 7)
        self.assertRaises(ValueError, layout, parts, "a", 103, 8)
        parts["a.b01"] = b"x"
        self.assertRaises(ValueError, layout, parts, "a", 100, 8)

    def test_boot_events(self):
        report = record("adsp-lab")
        self.assertTrue(report["virtual_hardware"])
        for key in ("firmware_authentication_verified", "adsp_started", "native_boot_verified"):
            self.assertIs(report[key], False)
        self.assertEqual(set(report["cases"]), set(CASES))
        for case, (name, error) in CASES.items():
            lines = ["Linux version 6.1.174-velox-target test", "Machine model: linux,dummy-virt",
                     "Load bootconfig: 232 bytes", "psci: PSCIv1.1 detected in firmware.",
                     "CPU: All CPU(s) started at EL2", "Protected nVHE mode initialized successfully",
                     "Run /velox-init as init process", "BTF mismatch"]
            lines += [f"PHY /lib/modules/{m}.ko errno=0" for m in DRIVERS]
            lines += ([f"[1] VXMDT reject {name} -{error}"] if error else
                      ["[1] VXMDT ready 56", "[2] VXMDT matched adsp_dtb.mdt", "[3] VXMDT matched adsp.mdt"])
            lines += [f"PHY /adsp_probe.ko errno={error}", f"VXMDT result {error}", "reboot: Power down"]
            log = "\n".join(lines)
            self.assertEqual(dict(validate(log, case), qmp_reason="guest-shutdown", terminal_psci_smc=True),
                             report["cases"][case])
            for bad in (log+"\nVXMDT ready 56", log.replace("dummy-virt", "phone"),
                        log.replace("mdt_loader", "other"), log+"\nBUG:", log.replace("Power down", "restart"),
                        log.replace("VXMDT result", "missing"), log+"\nPHY /lib/modules/unexpected.ko errno=0"):
                self.assertRaises(ValueError, validate, bad, case)
