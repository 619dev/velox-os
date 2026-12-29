import json
import unittest
from subprocess import CompletedProcess

from entry import KEYS
from fastboot_rejoin import verify
from rehearse import record
from test_usb_watch import node


class FastbootRejoinTests(unittest.TestCase):
    def replay(self, frames, change=None, switched=False):
        timeline = iter([[node(3)]]*3 + frames)
        self.calls = []
        now = [0]
        values = record("recovery-entry")

        def command(*args):
            if args == ("devices",):
                serial = "other" if switched and len(self.calls) >= len(KEYS) else "private-id"
                return CompletedProcess(args, 0, serial + " fastboot\n", "")
            self.assertEqual(args[:3], ("-s", "private-id", "getvar"))
            key = args[3]
            self.assertIn(key, KEYS)
            self.calls.append(key)
            if key == "supports-boot":
                return CompletedProcess(args, 1, "", "variable not found")
            value = values[key]
            if change and len(self.calls) > len(KEYS):
                value = change.get(key, value)
            return CompletedProcess(args, 0, "", key + ": " + value)

        def pause(delta):
            now[0] += delta

        result = verify(command, lambda: next(timeline, []), lambda: now[0], pause)
        self.assertEqual(self.calls, list(KEYS)*2)
        self.assertNotIn("private-id", json.dumps(result))
        return result

    def test_rejoin(self):
        report = self.replay([[], [], [node(4, 101)]] + [[node(3, 101)]]*5)
        self.assertTrue(report["fastboot_exchange_verified"])
        self.assertFalse(report["independent_recovery_verified"] or report["native_boot_verified"]
                         or report["temporary_boot_attempted"])

    def test_record(self):
        result = self.replay([[]]*29 + [[node(3, 101)]]*5)
        self.assertEqual(result, record("fastboot-rejoin"))

    def test_stop_on_wrong_device(self):
        for invalid in (node(1, 101), node(3), dict(node(3, 101), **{"USB Product Name": "QUSB_BULK"}),
                        dict(node(3, 101), **{"USB Serial Number": "wrong"})):
            self.assertRaises(ValueError, self.replay, [[], [], [invalid]])
            self.assertEqual(self.calls, list(KEYS))

    def test_require_stable_bootloader(self):
        frames = [[], []] + [[node(3, 101)]]*5
        for change in ({"current-slot": "a"}, {"is-userspace": "yes"}, {"slot-unbootable:b": "yes"}):
            self.assertRaises(ValueError, self.replay, frames, change)
        self.assertRaises(ValueError, self.replay, frames, None, True)
        self.assertRaises(ValueError, self.replay, frames[:-1])
        self.assertRaises(ValueError, self.replay, [])
