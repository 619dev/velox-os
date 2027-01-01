# SPDX-License-Identifier: AGPL-3.0-only
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import recovery_state as state


class SampleTests(unittest.TestCase):
    def observe(self, data):
        with tempfile.NamedTemporaryFile() as sample:
            sample.write(data)
            sample.flush()

            def run(command):
                script = shlex.split(command)[2]
                self.assertTrue(script.startswith(state.IDENTITY))
                script = script[len(state.IDENTITY):]
                return subprocess.check_output(["sh", "-c", script], env={"node": sample.name}).decode()

            with patch.object(state, "usb_shell", return_value=run), patch.object(state, "check_identity") as identity:
                result = state.observe()
                self.assertEqual(identity.call_count, 2)
                return result

    def test_double_read(self):
        message = bytearray(b"bootonce-bootloader".ljust(2048, b"\0"))
        self.assertEqual(self.observe(message), dict(category="bootonce-bootloader", length=19,
                         terminated=True, padding="zero", recovery_zero=True, stage_zero=True,
                         stable=True, all_checked_bytes_zero=False))
        message[831] = message[832] = 1
        result = self.observe(message)
        self.assertFalse(result["stage_zero"])
        self.assertFalse(result["recovery_zero"])
        self.assertTrue(self.observe(bytes(2048))["all_checked_bytes_zero"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.observe(bytes(2047))

    def test_redacted(self):
        for raw, category, pad in [(b"private", "unknown_ascii", "zero"),
                                   (b"private\xff", "unknown_binary", "zero"),
                                   (b"\xff"*32, "all_ff", "none"),
                                   (b"\0private", "empty", "mixed"),
                                   (b"bootloader\0"+b"\xff"*21, "bootloader", "ff")]:
            result = state.describe(raw.ljust(32, b"\0"))
            self.assertEqual((result["category"], result["padding"]), (category, pad))
            self.assertNotIn("private", str(result))

    def test_invalid_samples(self):
        row = "0 "*34
        for other in ("", "0 "*33, "1 "+"0 "*33, "0 "*33+"2", "256 "+"0 "*33, row+"\n"+row):
            with self.assertRaises(ValueError):
                state.parse(row+"\n"+other)
