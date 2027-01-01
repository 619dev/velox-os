# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.loader_lab import READY, legacy_control, missing_worker, modules, verify


class LoaderLab(unittest.TestCase):
    def test_vendor_results(self):
        proof = record("loader-lab")
        self.assertTrue(proof["virtual_hardware"] and proof["vendor_loader"])
        self.assertEqual(proof["vendor_modules"], 81)
        for key in ("physical_handshake_verified", "native_boot_verified", "adsp_started"):
            self.assertIs(proof[key], False)
        failures = {"missing": "request_firmware failed: -2",
                    "bad_data": "Failed to load program segments: -74",
                    "timeout": "can't start rproc velox-fixture: -110"}
        self.assertEqual(set(proof["cases"]), {"normal", *failures})
        prefix = "adsp-loader velox-loader: adsp_load_fw: "
        base = ["Machine model: linux,dummy-virt", "Load bootconfig: 232 bytes",
                "psci: PSCIv1.1 detected in firmware.", "CPU: All CPU(s) started at EL2",
                "Protected nVHE mode initialized successfully", "Run /velox-init as init process"]
        stopped = "\n".join(base + ["VELOX07 reject exec", "reboot: Power down"])
        self.assertEqual(dict(missing_worker(stopped, "no_worker"), terminal_psci_smc=True,
                              qmp_reason="guest-shutdown"), proof["no_worker"])
        for event in ("PHY /remote_fixture.ko", "VXRP start", "VXLD queued", READY):
            self.assertRaises(ValueError, missing_worker, stopped+"\n"+event, "no_worker")
        base.extend([READY, "PHY /remote_fixture.ko errno=0", "BTF mismatch"])
        base += ["PHY "+path+" errno=0" for path in modules()]
        control = "\n".join(base + ["VXLD legacy read-only", "reboot: Power down"])
        self.assertEqual(dict(legacy_control(control, "legacy"), terminal_psci_smc=True,
                              qmp_reason="guest-shutdown"), proof["legacy"])
        for bad in (control+"\nVXLD queued", control+"\nVXRP load", control+"\nVXLD legacy read-only",
                    control.replace("VXLD legacy read-only", ""), control+"\npowering up velox-fixture"):
            self.assertRaises(ValueError, legacy_control, bad, "legacy")
        base += ["VXLD scoped 1", prefix+"Load default ADSP", prefix+"Load default ADSP DTB",
                 "powering up velox-fixture", "[1] VXLD queued"]
        for case, result in proof["cases"].items():
            lines = base.copy()
            if case != "missing":
                lines.append("VXRP load")
            if case in ("normal", "timeout"):
                lines.append("VXRP start")
            if case in failures:
                lines += [failures[case], prefix+"Q6 image loading failed", "VXLD unconfirmed"]
            else:
                lines += ["remote processor velox-fixture is now up", "VXLD running", "VXLD scoped 0", "VXRP stop",
                          "stopped remote processor velox-fixture", "VXLD released"]
            log = "\n".join(lines + ["VXLD offline", "reboot: Power down"])
            self.assertEqual(dict(verify(log, case), terminal_psci_smc=True,
                                  qmp_reason="guest-shutdown"), result)
            for bad in (log.replace(READY, ""), log.replace(READY, "VELOX07 reject exec"),
                        log+"\nVXRP stop", log+"\nVXLD queued", log+"\nVXLD running",
                        log.replace("VXLD scoped 1", ""), log+"\nVXLD scoped 0",
                        log.replace("VXLD offline", ""), log.replace("Load default ADSP DTB", "other"),
                        log.replace("adsp_loader_dlkm", "other"), log+"\nKernel panic"):
                self.assertRaises(ValueError, verify, bad, case)
