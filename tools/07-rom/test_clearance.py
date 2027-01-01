# SPDX-License-Identifier: AGPL-3.0-only
import shlex
import subprocess
import unittest
from unittest.mock import patch

import recovery_clearance as check


class ClearanceTests(unittest.TestCase):
    def sample(self, data):
        def execute(command):
            script = shlex.split(command)[2]
            self.assertTrue(script.startswith(check.IDENTITY))
            script = script[len(check.IDENTITY):].replace(' "$node"', '')
            return subprocess.check_output(["sh", "-c", script], input=data).decode()
        with patch.object(check, "usb_shell", return_value=execute), patch.object(check, "check_identity"):
            return check.observe()

    def test_full_width(self):
        for value, expected in ((b"", "empty"), (b"bootonce-bootloader", "once"),
                                (b"bootonce-bootloader\0tail", "other"), (b"\0tail", "other")):
            self.assertEqual(self.sample(value.ljust(2048,b"\0"))["command"], expected)
        for start, end, name in ((32,63,"status"), (64,831,"recovery"),
                                 (832,863,"stage"), (864,2047,"reserved")):
            for offset in (start, end):
                data = bytearray(2048)
                data[offset] = 1
                result = self.sample(data)
                self.assertEqual([k for k,v in result.items() if not v], [name+"_zero"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.sample(bytes(2047))

    def test_drift(self):
        with patch.object(check, "usb_shell") as shell, patch.object(check, "check_identity"):
            shell.return_value.side_effect = ["once 0 0 0 0", "once 0 0 0 1"]
            with self.assertRaises(ValueError):
                check.observe()
