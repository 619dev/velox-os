# SPDX-License-Identifier: AGPL-3.0-only
import json
from subprocess import CompletedProcess
import unittest
from unittest.mock import patch

from cold_return import Endpoint
from entry import KEYS
from init_restore import PROFILES, QUERIES
from rehearse import record
from rescue_visit import drill, visit, wait_android
from test_usb_watch import node


class RescueVisitTests(unittest.TestCase):
    before = Endpoint("private-id", 678912, 100, "transport_id:1")

    def setUp(self):
        self.now = 0
        self.calls = []
        self.device = node(3, 101)

    def pause(self, seconds):
        self.now += seconds

    def run_visit(self, missing=(), *, ack="OKAY", capacity="0x800000", change=None, witness=None):
        values = dict(record("recovery-entry"))
        values.update({"has-slot:init_boot_b": "no", "is-logical:init_boot_b": "no",
                       "partition-size:init_boot_b": capacity})

        def scan():
            return [] if self.now < 0.5 else [self.device]

        def sdk(*args):
            if args == ("devices",):
                return CompletedProcess(args, 0, self.device["USB Serial Number"]+" fastboot\n", "")
            self.calls.append(args)
            if args == ("-s", "private-id", "reboot"):
                return CompletedProcess(args, 0, "", ack)
            self.assertEqual(args[:3], ("-s", "private-id", "getvar"))
            key = args[3]
            self.assertIn(key, KEYS+QUERIES)
            if key == change:
                self.device = node(3, 102)
            if values[key] is None or key.split(":")[0] in missing:
                return CompletedProcess(args, 1, "", "GetVar Variable Not found")
            return CompletedProcess(args, 0, "", key+": "+values[key])
        return visit(self.before, sdk, scan, lambda: self.now, self.pause, witness=witness)

    def test_cold_to_reboot(self):
        for missing in PROFILES:
            with self.subTest(missing=missing):
                self.setUp()
                result = self.run_visit(missing)
                self.assertEqual(result["usb_queries"]["missing"], list(missing))
                self.assertNotIn("private-id", json.dumps(result))
                self.assertEqual([c[-1] for c in self.calls[:-1]], list(KEYS*2+(KEYS+QUERIES)*2+KEYS*2))
                self.assertEqual(self.calls[-1], ("-s", "private-id", "reboot"))
                self.assertFalse(result["physical_restore_verified"])

    def test_wrong_phone_before_first_query(self):
        self.device["USB Serial Number"] = "different"
        self.assertRaises(ValueError, self.run_visit)
        self.assertFalse(self.calls)

    def test_reenumeration_blocks_return(self):
        for key in ("current-slot", "has-slot:init_boot_b", "partition-size:init_boot_b"):
            self.setUp()
            self.assertRaises(ValueError, self.run_visit, change=key)
            self.assertNotIn("reboot", [c[-1] for c in self.calls])

    def test_capacity_failure_allows_only_checked_return(self):
        self.assertIsNone(self.run_visit(capacity="0x1000000")["usb_queries"])
        self.assertEqual([c[-1] for c in self.calls[-len(KEYS)-1:]], list(KEYS)+["reboot"])

    def test_bad_ack_never_retried(self):
        for ack in ("", "FAILED OKAY", "OKAY OKAY", "notOKAY"):
            self.setUp()
            self.assertRaises(ValueError, self.run_visit, ack=ack)
            self.assertEqual(sum(c[-1] == "reboot" for c in self.calls), 1)

    def test_return_needs_new_android_transport(self):
        rows = iter(["", "private-id device usb:1 transport_id:1", "other device usb:1 transport_id:2",
                     "private-id device usb:1 transport_id:3"])

        def read(*args):
            if args == ("devices", "-l"):
                return next(rows)
            self.assertEqual(args, ("-t", "3", "shell", "getprop", "sys.boot_completed"))
            return "1"
        wait_android(self.before, read, lambda: self.now, self.pause)
        self.assertEqual(self.now, 6)

    @patch("rescue_visit.after_return", return_value={"original_b_state_verified": True})
    @patch("rescue_visit.wait_android")
    @patch("rescue_visit.visit", return_value={"usb_queries": None})
    @patch("rescue_visit.endpoint", return_value=before)
    @patch("rescue_visit.sdk")
    @patch("rescue_visit.prepare", side_effect=[(1, 2), (1, 3)])
    def test_changed_backup_invalidates_result(self, prep, sdk, endpoint, visit, wait, after):
        sdk.return_value = CompletedProcess([], 0, record("fastboot-loopback")["client"], "")
        notices = []
        self.assertRaises(ValueError, drill, None, None, notices.append)
        self.assertEqual(notices, ["ready", "return accepted"])
        after.assert_called_once_with(self.before, 1, 2)

    def test_sdk_zero_exit_remote_fail_is_scoped(self):
        from init_rescue_check import value
        key = "is-logical:init_boot_b"
        failure = f"getvar:{key}    FAILED (remote: 'GetVar Variable Not found')\nFinished. Total time: 0.001s\n"
        self.assertIsNone(value(key, CompletedProcess([], 0, "", failure)))
        for message in (failure.replace(key, "has-slot:init_boot_b"), failure + "timeout",
                        failure + failure, failure + key + ": no", "GetVar Variable Not found",
                        failure.replace("GetVar Variable Not found", "Permission denied")):
            self.assertRaises(ValueError, value, key, CompletedProcess([], 0, "", message))
        for required in ("max-download-size", "partition-size:init_boot_b"):
            response = CompletedProcess([], 0, "", failure.replace(key, required))
            self.assertRaises(ValueError, value, required, response)

    def test_local_witness_failure_still_rechecks_before_return(self):
        def timeout(instance):
            self.assertEqual(instance, 101)
            raise TimeoutError
        result = self.run_visit(witness=timeout)
        self.assertFalse(result["restarted_worker_matches"])
        self.assertEqual([c[-1] for c in self.calls[-len(KEYS)-1:]], list(KEYS)+["reboot"])

    def test_usb_change_during_witness_prevents_return(self):
        def change(instance):
            self.device = node(3, instance+1)
            return True
        self.assertRaises(ValueError, self.run_visit, witness=change)
        self.assertNotIn("reboot", [c[-1] for c in self.calls])
