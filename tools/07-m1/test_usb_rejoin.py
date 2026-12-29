import json
import unittest

from rehearse import record
from test_usb_watch import node
from usb_rejoin import rejoin


class RejoinTests(unittest.TestCase):
    def replay(self, frames, transports=("device",), slot="_b"):
        timeline = iter([[node()], [node()]] + frames)
        results = iter(transports)
        now = [0]
        commands = []

        def run(*args):
            if args == ("devices", "-l"):
                if not commands:
                    return "private-id device usb:1 transport_id:7"
                state = next(results)
                if state == "missing":
                    return ""
                if state == "other":
                    return "different device usb:1 transport_id:9"
                if state == "same":
                    return "private-id device usb:1 transport_id:7"
                return "private-id " + state + " usb:1 transport_id:9"
            self.assertEqual(args[:4], ("-t", "7" if len(commands) < 5 else "9", "shell", "getprop"))
            commands.append(args)
            return {"ro.product.model": "PJD110", "ro.build.fingerprint": record("receipt")["build"],
                    "ro.boot.slot_suffix": "_b" if len(commands) <= 5 else slot, "ro.bootmode": "normal",
                    "sys.boot_completed": "1"}[args[4]]

        def pause(delta):
            now[0] += delta

        result = rejoin(run, lambda: next(timeline, []), lambda: now[0], pause)
        self.assertEqual(len(commands), 10)
        self.assertNotIn("private-id", json.dumps(result))
        self.assertNotIn("678912", json.dumps(result))
        return result

    def test_stable_rejoin_after_authorization(self):
        frames = [[node()], [], [], [node(4, 101)]] + [[node(1, 101)]] * 8
        report = self.replay(frames, ("missing", "unauthorized", "offline", "same", "device"))
        self.assertEqual(report["absent_samples"], 2)
        self.assertTrue(report["new_usb_instance"] and report["new_adb_transport"])
        self.assertFalse(report["fastboot_exchange_verified"] or report["independent_recovery_verified"]
                         or report["native_boot_verified"])

    def test_record(self):
        result = self.replay([[]]*17 + [[node(1, 101)]]*4)
        self.assertEqual(result, record("usb-rejoin"))

    def test_stop_before_querying_other_modes_or_phones(self):
        for invalid in (node(3, 101), dict(node(), **{"USB Product Name": "QUSB_BULK"}),
                        dict(node(), **{"USB Serial Number": "different"}), node()):
            self.assertRaises(ValueError, self.replay, [[], [], [invalid]])
        frames = [[], []] + [[node(1, 101)]] * 4
        self.assertRaises(ValueError, self.replay, frames, ("other",))
        self.assertRaises(ValueError, self.replay, frames, ("device",), "_a")

    def test_reject_incomplete_rejoin(self):
        for frames in ([], [[], [node(1, 101)]], [[], []] + [[node(1, 101)]] * 3,
                       [[], [], [node(1, 101)], [node(1, 102)], [node(1, 101)]]):
            self.assertRaises(ValueError, self.replay, frames)
