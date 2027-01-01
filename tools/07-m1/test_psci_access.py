# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from psci_access import CHECK, analyze, observe


class Availability(unittest.TestCase):
    def test_options_do_not_disclose_arguments(self):
        with tempfile.TemporaryDirectory() as root:
            def sample(line):
                for path, data in (("cmdline", line), ("filesystems", "nodev debugfs"),
                                   ("mounts", ""), ("mode", "cold")):
                    (Path(root)/path).write_text(data+"\n")
                cmd = CHECK.replace("/proc/", root+"/").replace("/sys/kernel/reboot/", root+"/")
                cmd = cmd.replace("/sys/kernel/debug", root)
                raw = subprocess.check_output(["sh", "-c", cmd], text=True)
                self.assertNotIn("private", raw)
                return analyze(raw)
            for arg, expected in (("", "default"), ("debugfs=off", "off"),
                                  ("debugfs=no-mount", "no-mount"), ("debugfs=on", "on"),
                                  ("debugfs=private", "unknown"), ("-- debugfs=off", "default"),
                                  ("debugfs=on debugfs=off", "unknown")):
                report = sample("serial=private " + arg)
                self.assertEqual(report["debugfs_option"], expected)
                self.assertTrue(report["debugfs_registered"])
                self.assertEqual(report["system_reset2"], "unknown")
                self.assertFalse(report["warm_reset_verified"])

    def test_capabilities_and_errors(self):
        prefix = "1\ndefault\n1\n0\n1\n1\n1\ncold\n"
        report = analyze(prefix + "PSCIv1.1\nsupported")
        self.assertFalse(report["tools"]["unshare"])
        self.assertEqual(report["system_reset2"], "supported")
        for bad in ("", prefix, prefix+"unexpected", prefix+"PSCIv1.1\nsupported\nextra"):
            self.assertRaises(ValueError, analyze, bad)
        self.assertRaises(ValueError, observe, lambda *args: "")
