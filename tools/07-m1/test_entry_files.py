# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from modified_init import entries
from target import entry_files
from target.entry_ram import inert_archive
from target.adsp_embedded import space


class CheckedInputs(unittest.TestCase):
    def test_expected_set(self):
        paths = entry_files.paths()
        expected = {"/lib/modules/"+name+".ko" for name in record("adsp-usb")["order"]}
        expected -= {"/lib/modules/ucsi_glink.ko", "/lib/modules/pmic_glink.ko"}
        expected.update(("/velox-init", "/adsp_guard.ko", "/velox_ucsi_status.ko",
                         "/pmic_glink.ko", "/ucsi_glink.ko"))
        self.assertEqual(set(paths), expected)
        self.assertEqual(len(paths), 94)
        files = {name: b"original" for name in paths}
        rendered = entry_files.render(files)
        files["/pmic_glink.ko"] = b"modified"
        self.assertNotEqual(entry_files.render(files), rendered)
        files.pop("/velox-init")
        self.assertRaises(ValueError, entry_files.render, files)

    def test_archive(self):
        name = b"velox-init"
        sample = inert_archive(16384, 4096, replacement=(name, 0o100500, 2048))
        self.assertEqual(entries(sample)[name][:2], (0o100500, 2048))

    def test_no_execution(self):
        markers = ["CPU: All CPU(s) started at EL2", "Protected nVHE mode initialized successfully",
                   "VXFILES reject 0", "Velox PID 1 unavailable, refusing fallback", "reboot: Power down"]
        log = "\n".join(markers)
        self.assertFalse(entry_files.check_rejected(log, b"velox-init")["pid1_executed"])
        for bad in (log.replace("reject 0", "reject 1"), log+log, log+"\nRun /init as init process",
                    log+"\nVXFW matched 56", log+"\nPHY /pmic_glink.ko errno=0", log+"\nKernel panic"):
            self.assertRaises(ValueError, entry_files.check_rejected, bad, b"velox-init")

    def test_replay(self):
        proof = record("sealed-entry")
        self.assertEqual(proof["verified_files"], 94)
        self.assertTrue(proof["virtual_hardware"])
        for key in ("native_boot_verified", "image_exported", "physical_usb_verified", "adsp_started"):
            self.assertIs(proof[key], False)
        self.assertEqual(proof["headroom_bytes"], space(proof["transport"]["runtime_bytes"], record("initrd-range")))
        self.assertGreater(min(proof["headroom_bytes"].values()), 0)
        cases = dict(proof["cases"])
        for name, baseline in record("adsp-observer")["cases"].items():
            self.assertEqual(cases.pop(name), baseline)
        self.assertEqual(proof["pre_exec_rejections"], 7)
        self.assertEqual(set(cases), {"replace-"+k for k in ("velox-init", "adsp_guard.ko", "velox_ucsi_status.ko",
                                                           "pmic_glink.ko", "ucsi_glink.ko")} |
                         {"fifo-driver", "truncate-driver"})
        for case in cases.values():
            self.assertEqual(case, dict(qmp_reason="guest-shutdown", terminal_psci_smc=True, vendor_modules=0,
                                        outcome="reject before PID 1", pid1_executed=False))
