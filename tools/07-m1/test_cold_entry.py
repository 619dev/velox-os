import json
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

from cold_entry import android_return, baseline, wait_entry
from entry import KEYS
from rehearse import record
from test_usb_watch import node


class ColdEntryTests(unittest.TestCase):
    def test_bind_verified_android(self):
        import test_bootloader_return
        fixture = test_bootloader_return.ReturnTests()
        fixture.setUp()
        android = dict(node(), **{"USB Serial Number": "device-id"})
        with patch("cold_entry.record", return_value={"android_inventory_sha256": fixture.baseline}):
            self.assertEqual(baseline(fixture.fake_adb, lambda: [android]), (678912, 100))
            fixture.inventory["kernel"] = "different"
            self.assertRaises(ValueError, baseline, fixture.fake_adb, lambda: [android])

    def test_observed_android_return(self):
        import test_bootloader_return
        fixture = test_bootloader_return.ReturnTests()
        fixture.setUp()
        report = record("cold-entry")
        self.assertEqual(report["attempt"]["observed_after_disconnect"], "adb_interface")
        self.assertFalse(report["attempt"]["fastboot_exchange_verified"])
        saved = report["android_return"]
        self.assertEqual(saved["android_inventory_sha256"], record("roundtrip")["android_inventory_sha256"])
        fixture.state = saved["properties"].copy()
        android = dict(node(), **{"USB Serial Number": "device-id"})
        with patch("cold_entry.record", return_value={"android_inventory_sha256": fixture.baseline}):
            result = android_return(fixture.fake_adb, lambda: [android])
            self.assertEqual(result, saved | {"android_inventory_sha256": fixture.baseline})
            fixture.state["ro.boot.bootreason"] = "bootloader"
            self.assertRaises(ValueError, android_return, fixture.fake_adb, lambda: [android])

    def test_volume_down_return_distinct_from_other_returns(self):
        import test_bootloader_return
        fixture = test_bootloader_return.ReturnTests()
        fixture.setUp()
        android = dict(node(), **{"USB Serial Number": "device-id"})
        report = record("volume-down-return")
        saved = report["android_return"]
        self.assertFalse(report["attempt"]["fastboot_exchange_verified"])
        self.assertFalse(report["attempt"]["host_reboot_sent"])
        self.assertEqual(saved["android_inventory_sha256"], record("roundtrip")["android_inventory_sha256"])
        args = (fixture.fake_adb, lambda: [android])
        with patch("cold_entry.record", return_value={"android_inventory_sha256": fixture.baseline}):
            fixture.state = saved["properties"].copy()
            self.assertEqual(android_return(*args, volume_down=True),
                             saved | {"android_inventory_sha256": fixture.baseline})
            self.assertRaises(ValueError, android_return, *args)
            for key, value in (("ro.bootmode", "normal"), ("ro.boot.mode", "normal"),
                               ("ro.boot.bootreason", "bootloader"), ("sys.boot_completed", "0")):
                fixture.state = saved["properties"] | {key: value}
                self.assertRaises(ValueError, android_return, *args, volume_down=True)

    def replay(self, frames, changes=None):
        timeline = iter(frames)
        self.commands = []
        now = [0]
        values = record("recovery-entry") | (changes or {})

        def command(*args):
            self.commands.append(args)
            if args == ("devices",):
                return CompletedProcess(args, 0, "private-id fastboot\n", "")
            self.assertEqual(args[:3], ("-s", "private-id", "getvar"))
            key = args[3]
            self.assertIn(key, KEYS)
            if key == "supports-boot":
                return CompletedProcess(args, 1, "", "variable not found")
            return CompletedProcess(args, 0, "", key + ": " + values[key])

        def pause(delta):
            now[0] += delta

        return wait_entry(678912, 100, command, lambda: next(timeline, []), lambda: now[0], pause)

    def test_observed_transition(self):
        result = self.replay([[node()], [], [], [node(4, 102)]] + [[node(3, 102)]]*29)
        self.assertEqual((result["minimum_dwell_seconds"], result["query_rounds"]), (5, 2))
        self.assertEqual([args[-1] for args in self.commands if args[0] == "-s"], list(KEYS)*2)
        self.assertEqual(result["absent_samples"], 2)
        self.assertTrue(result["fastboot_exchange_verified"])
        self.assertFalse(result["independent_recovery_verified"] or result["native_boot_verified"]
                         or result["power_off_observed_by_host"])
        self.assertNotIn("private-id", json.dumps(result))

    def test_no_commands_on_ambiguous_or_emergency_interface(self):
        mixed = node(3, 101)
        mixed["IORegistryEntryChildren"].extend(node()["IORegistryEntryChildren"])
        for bad in (mixed, node(1, 101), node(3), dict(node(3, 102), **{"USB Product Name": "QUSB_BULK"}),
                    dict(node(3, 102), idVendor=0x05c6, idProduct=0x9008)):
            self.assertRaises(ValueError, self.replay, [[], [], [bad]])
            self.assertFalse(self.commands)

    def test_no_query_without_disconnect_or_stable_interface(self):
        for frames in ([], [[node(3, 102)]], [[], [node(3, 102)]], [[], []] + [[node(3, 102)]]*3):
            self.assertRaises(ValueError, self.replay, frames)
            self.assertFalse(self.commands)

    def test_cold_exchange_receipt_requires_usb_evidence(self):
        receipt = record("cold-fastboot")
        expected = receipt["fastboot"]
        self.assertEqual(expected, self.replay([[]]*expected["absent_samples"] + [[node(3, 102)]]*29))
        self.assertTrue(receipt["attempt"]["host_reboot_accepted"])
        self.assertFalse(receipt["attempt"]["temporary_boot_attempted"])
        # Identical Android properties occurred without an observed exchange.
        prior = record("volume-down-return")
        self.assertEqual(receipt["android_return"], prior["android_return"])
        self.assertFalse(prior["attempt"]["fastboot_exchange_verified"])
        self.assertNotEqual(receipt["android_return"]["properties"], record("bootloader-return")["properties"])

    def test_transient_or_replaced_fastboot_stops_after_first_round(self):
        for frame in ([], [node(3, 103)], [node(1, 102)],
                      [dict(node(3, 102), **{"USB Serial Number": "other"})]):
            frames = [[], []] + [[node(3, 102)]]*12 + [frame] + [[node(3, 102)]]*29
            self.assertRaises(ValueError, self.replay, frames)
            self.assertEqual([a[-1] for a in self.commands if a[0] == "-s"], list(KEYS))

    def test_reject_changed_bootloader(self):
        for change in ({"is-userspace": "yes"}, {"current-slot": "a"}, {"slot-unbootable:b": "yes"}):
            self.assertRaises(ValueError, self.replay, [[], []] + [[node(3, 102)]]*7, change)
