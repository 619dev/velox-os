# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target.gpio_lab import CASES, verify


class GPIOTest(unittest.TestCase):
    def test_virtual_results(self):
        report = record("gpio-lab")
        self.assertTrue(report["virtual_hardware"])
        self.assertFalse(report["native_boot_verified"] or report["hardware_long_press_verified"])
        self.assertEqual(set(report["cases"]), {"hold", "tap", "already-held", "release-hold", "other-key"})
        self.assertEqual(report["active_low"]["debounce_ms"], 15)
        self.assertEqual(report["active_low"]["cases"],
                         {name: report["cases"][name] for name in ("already-held", "release-hold")})
        for name, result in report["cases"].items():
            self.assertEqual(result["events"], CASES[name])
            self.assertEqual(result["cancelled"], name in ("hold", "release-hold"))
            self.assertTrue(result["terminal_psci_smc"])
            self.assertEqual(result["qmp_reason"], "guest-shutdown")

    def test_log(self):
        log = """psci: PSCIv1.1 detected in firmware.
CPU: All CPU(s) started at EL2
Protected nVHE mode initialized successfully
PL061 GPIO chip registered
input: soc:gpio_keys as /devices/platform/soc/soc:gpio_keys/input/input0
Run /velox-init as init process
VXKEY opened
VXKEY watching
VXKEY down
VXKEY result -4
reboot: Power down
"""
        self.assertTrue(verify("hold", log)["cancelled"])
        for bad in (log.replace("PL061", "unknown"), log.replace("VXKEY down", "VXKEY up"),
                    log.replace("-4", "-2"), log+"VXKEY result -4", log+"Kernel panic",
                    log.replace("VXKEY watching", ""), log.replace("gpio_keys", "other")):
            self.assertRaises(ValueError, verify, "hold", bad)
        for case in ("tap", "release-hold", "already-held", "other-key"):
            self.assertRaises(ValueError, verify, case, log)
