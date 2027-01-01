# SPDX-License-Identifier: AGPL-3.0-only
import subprocess
import unittest

from psci_isolated import PRIVATE, READONLY, result
from rehearse import record


class Isolation(unittest.TestCase):
    def test_mount_checks(self):
        def accepts(script, rows):
            check = script.replace("/proc/self/mountinfo", "").replace("/proc/mounts", "")
            return subprocess.run(["sh", "-c", check], input=rows, text=True).returncode == 0
        for flag in ("", "shared:1 ", "master:2 ", "propagate_from:3 "):
            sample = f"1 2 3:4 / /sys rw {flag}- sysfs sysfs rw\n"
            self.assertEqual(accepts(PRIVATE, sample), not flag)
        self.assertFalse(accepts(PRIVATE, ""))
        mounted = "debugfs /sys/kernel/debug debugfs ro,nosuid,nodev,noexec 0 0\n"
        self.assertTrue(accepts(READONLY, mounted))
        for bad in (mounted*2, "", mounted.replace("ro,", "rw,"), mounted.replace("/sys", "/other")):
            self.assertFalse(accepts(READONLY, bad))

    def test_require_cleanup(self):
        raw = "initial\nisolated\nprivate\nreadonly\ncold\nPSCIv1.1\nsupported\nremoved\nunchanged"
        self.assertEqual(result(raw), record("psci-isolated"))
        for bad in ("", "initial\nisolated\nstopped\nunchanged", raw.replace("removed", ""),
                    raw.replace("unchanged", ""), raw.replace("private", "shared")):
            self.assertRaises(ValueError, result, bad)
