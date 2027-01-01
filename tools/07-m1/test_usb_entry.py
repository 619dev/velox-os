# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from target.entry_check import evidence


class EmbeddedEntry(unittest.TestCase):
    def test_order_and_identity(self):
        token = "a" * 32
        status = "reject USB suppliers"
        modules = ["sdam", "eud"]
        lines = ["psci: PSCIv1.1 detected in firmware.", "CPU: All CPU(s) started at EL2",
                 "Protected nVHE mode initialized successfully", "Run /velox-init as init process",
                 "PHY /lib/modules/sdam.ko errno=0", "PHY /lib/modules/eud.ko errno=0",
                 f"[ 2] VELOX07 waffle pid1 {status} run={token}", f"VELOX07 {status}", "reboot: Power down"]
        log = "\n".join(lines)
        evidence(log, token, status, modules)
        for damaged in (log.replace(token, "b" * 32), log.replace("errno=0", "errno=1"),
                        log.replace(lines[5], lines[4]), log.replace(lines[4], ""),
                        log.replace(lines[5], lines[5] + "\nPHY /lib/modules/late.ko errno=0"),
                        log + "\nVELOX07 USB session released", log + "\nBUG: fault",
                        "\n".join(lines[:-2] + lines[-2:][::-1])):
            with self.subTest(damaged=damaged), self.assertRaises(ValueError):
                evidence(damaged, token, status, modules)
        with self.assertRaises(ValueError):
            evidence(log, token, status, [])
