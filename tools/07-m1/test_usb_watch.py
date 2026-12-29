import json
import unittest
from unittest.mock import patch

from rehearse import record
from usb_watch import interface, observe, registry


def node(code=1, instance=100):
    return {"USB Serial Number": "private-id", "locationID": 678912, "IORegistryEntryID": instance,
            "IORegistryEntryChildren": [{"bInterfaceClass": 255, "bInterfaceSubClass": 66,
                                         "bInterfaceProtocol": code}]}


class WatchTests(unittest.TestCase):
    def replay(self, frames, serial="private-id", slot="_b"):
        calls = []
        timeline = iter(frames)
        now = [0]

        def run(*args):
            calls.append(args)
            if args == ("devices", "-l"):
                return serial + " device usb:1 transport_id:7"
            self.assertEqual(args[:4], ("-t", "7", "shell", "getprop"))
            return {"ro.product.model": "PJD110", "ro.build.fingerprint": record("receipt")["build"],
                    "ro.boot.slot_suffix": slot, "ro.bootmode": "normal", "sys.boot_completed": "1"}[args[4]]

        def scan():
            if not calls or len(calls) == 1:
                return [node()]
            self.assertEqual(len(calls), 6)
            return next(timeline)

        def pause(delta):
            now[0] += delta

        report = observe(1, run, scan, lambda: now[0], pause)
        self.assertEqual(len(calls), 6)
        self.assertNotIn("private-id", json.dumps(report))
        self.assertNotIn("678912", json.dumps(report))
        self.assertFalse(report["fastboot_exchange_verified"] or report["native_boot_verified"]
                         or report["independent_recovery_verified"])
        return report

    def test_disconnect_and_new_instance(self):
        frames = [[node()], [dict(node(), locationID=123)], [node(3, 101)], [node(3, 102)], [node(3, 102)]]
        events = self.replay(frames)["events"]
        self.assertEqual([e["interface"] for e in events], ["absent", "fastboot_interface", "fastboot_interface"])
        self.assertTrue(all(e["instance_changed"] for e in events))

    def test_early_stop(self):
        for change in ({"USB Product Name": "QUSB_BULK"}, {"idVendor": 0x05c6, "idProduct": 0x9008}):
            result = self.replay([[dict(node(), **change)]])
            self.assertEqual(result["last_interface"], "emergency_candidate")
            self.assertEqual(result["samples"], 1)
        mixed = node()
        mixed["IORegistryEntryChildren"].extend(node(3)["IORegistryEntryChildren"])
        self.assertEqual(self.replay([[mixed]])["last_interface"], "ambiguous")
        self.assertEqual(interface(node(4)), "other")

    def test_binding_and_scope(self):
        self.assertRaises(ValueError, self.replay, [], serial="other")
        self.assertRaises(ValueError, self.replay, [], slot="_a")
        self.assertRaises(ValueError, self.replay, [[node(), node()]])
        for value in (False, 0, 301):
            self.assertRaises(ValueError, observe, value, run=lambda *a: self.fail())

    @patch("usb_watch.subprocess.run")
    def test_registry_failure_is_not_disconnect(self, run):
        run.return_value.returncode = 1
        self.assertRaises(ValueError, registry)
        run.return_value.returncode = 0
        run.return_value.stdout = b""
        self.assertEqual(registry(), [])

    def test_baseline(self):
        baseline = record("usb-watch")
        self.assertGreaterEqual(baseline["elapsed_ms"], 10000)
        self.assertGreater(baseline["samples"], 1)
        result = self.replay([[node()]]*5)
        for key in result.keys() - {"samples", "elapsed_ms"}:
            self.assertEqual(result[key], baseline[key])
