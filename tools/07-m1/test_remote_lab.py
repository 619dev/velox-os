# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.remote_lab import verify


class RemoteLab(unittest.TestCase):
    def test_reference_counts(self):
        proof = record("remote-lab")
        self.assertTrue(proof["virtual_hardware"])
        for key in ("physical_handshake_verified", "native_boot_verified", "adsp_started"):
            self.assertIs(proof[key], False)
        for mode, error, calls in (("normal", 0, ["load", "start"]), ("missing", 2, []),
                                   ("bad_data", 74, ["load"]), ("timeout", 110, ["load", "start"])):
            lines = ["Machine model: linux,dummy-virt", "Load bootconfig: 232 bytes",
                     "psci: PSCIv1.1 detected in firmware.", "CPU: All CPU(s) started at EL2",
                     "Protected nVHE mode initialized successfully", "Run /velox-init as init process",
                     "PHY /remote_fixture.ko errno=0", "powering up velox-fixture"]
            lines.extend("[1] VXRP "+k for k in calls)
            if not error:
                lines.append("remote processor velox-fixture is now up")
            lines.append(f"VXRP acquire {error}")
            if not error:
                lines.extend(["[2] VXRP stop", "stopped remote processor velox-fixture"])
            lines.extend(["VXRP offline", "reboot: Power down"])
            log = "\n".join(lines)
            self.assertEqual(proof["cases"][mode], dict(verify(log, mode), terminal_psci_smc=True,
                                                        qmp_reason="guest-shutdown"))
            for bad in (log.replace("VXRP offline", ""), log+"\nVXRP start", log+"\nVXRP stop",
                        log+"\npowering up velox-fixture", log.replace("VXRP acquire", "missing"),
                        log+"\nKernel panic", log+"\nPHY /unexpected.ko errno=0"):
                self.assertRaises(ValueError, verify, bad, mode)
