# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from target.restart import ENTRY, RESULTS, evidence


class RestartTests(unittest.TestCase):
    token = "ca" * 16
    boot = ("Linux version 6.1.174-velox-target test\nMachine model: linux,dummy-virt\n"
            "Load bootconfig: 232 bytes\n" + ENTRY + "\n")

    def log(self, mode):
        result = RESULTS[mode]
        first = self.boot + ("TEST worker stalled\n" if mode == "stall" else "")
        return (first + f"VELOX07 {result}\nVXRETURN {self.token} {result}\n"
                "VELOX07 restart requested\nreboot: Restarting system\n" + self.boot +
                "VELOX07 previous result confirmed\nreboot: Power down\n")

    def test_roundtrip(self):
        for mode in ("stall", "missing", "ready", "fifo"):
            self.assertEqual(evidence(self.log(mode), "target", mode, self.token), RESULTS[mode])

    def test_no_second_attempt(self):
        log = self.log("ready")
        for bad in (log + self.boot, log + "reboot: Restarting system", log + "PHY retry",
                    log.replace(ENTRY, "Run /init as init process", 1),
                    log.replace("previous result confirmed", "reject previous receipt"),
                    log.replace("reboot: Power down", ""), log + "Kernel panic"):
            self.assertRaises(ValueError, evidence, bad, "target", "ready", self.token)

    def test_receipt_and_fault_must_match(self):
        log = self.log("stall")
        for bad in (log.replace(self.token, "00" * 16), log.replace("TEST worker stalled", ""),
                    log.replace("reject worker timeout", "worker complete", 1),
                    log.replace("VXRETURN", "VXRETURN VXRETURN"), log + "VXRETURN stale"):
            self.assertRaises(ValueError, evidence, bad, "target", "stall", self.token)
        self.assertRaises(ValueError, evidence, self.log("missing"), "target", "fifo", self.token)
        self.assertRaises(ValueError, evidence, self.log("ready"), "stock", "ready", self.token)
