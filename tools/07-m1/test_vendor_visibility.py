# SPDX-License-Identifier: AGPL-3.0-only
from subprocess import CompletedProcess
import unittest

from entry import KEYS as BASE
from rehearse import record
from test_usb_watch import node
from vendor_visibility import KEYS, observe, parse


class VisibilityTests(unittest.TestCase):
    def replay(self, second="0x800000", block="4096"):
        calls = []
        sizes = iter(["0x800000", second])

        def command(*args):
            if args == ("devices",):
                return CompletedProcess(args, 0, "private-id fastboot\n", "")
            self.assertEqual(args[:3], ("-s", "private-id", "getvar"))
            key = args[3]
            calls.append(key)
            if key == KEYS[0]:
                value = next(sizes)
            elif key == KEYS[1]:
                value = block
            else:
                value = record("recovery-entry")[key]
            if value is None:
                return CompletedProcess(args, 1, "", "Variable not found")
            return CompletedProcess(args, 0, "", f"{key}: {value}\nFinished.")

        result = observe(("private-id", 678912, 102), {"capacity": 8388608, "size": 4096},
                         command, lambda: [node(3, 102)])
        self.assertEqual(tuple(calls), BASE + KEYS + BASE + KEYS + BASE)
        return result

    def test_observed_flags_only(self):
        self.assertEqual(self.replay(), record("vendor-visibility"))
        self.assertIsNone(self.replay(block=None)["logical_block_matches_backup"])
        self.assertFalse(self.replay(block="0x200")["logical_block_matches_backup"])

    def test_conflicting_responses(self):
        self.assertRaises(ValueError, self.replay, "0x400000")
        for value in ("0", "-512", "0x201", "512\nlogical-block-size: 4096", "0x", "1"*21):
            self.assertRaises(ValueError, self.replay, block=value)
        self.assertRaises(ValueError, parse, "other", CompletedProcess([], 0, "", "other: 512"))
