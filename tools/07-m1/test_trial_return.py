# SPDX-License-Identifier: AGPL-3.0-only
import json
import unittest
from unittest.mock import patch

from trial_return import observe


class TrialTests(unittest.TestCase):
    def test_reason_categories_are_not_receipts(self):
        def shell(*args):
            if args[0] == "getprop":
                return {"ro.bootmode": "reboot", "ro.boot.mode": "normal",
                        "ro.boot.bootreason": "bootloader", "sys.boot.reason": "private-data"}[args[1]]
            self.assertTrue(args[0].startswith("su -c "))
            return "0 1 2"

        with patch("trial_return.usb_shell", return_value=shell), patch("trial_return.check_identity"):
            result = observe()
        self.assertNotIn("private-data", json.dumps(result))
        self.assertFalse(result["pid1_verified"])
        self.assertEqual(result["mentions"]["previous_watchdog"], 1)
        self.assertEqual(result["properties"]["ro.boot.bootreason"], "bootloader")

    def test_bad_counts_rejected(self):
        for bad in ("", "1 2", "-1 2 3", "0 1 0 log", "1"*9+" 0 1"):
            with patch("trial_return.usb_shell", return_value=lambda *args: bad), \
                    patch("trial_return.check_identity"):
                self.assertRaises(ValueError, observe)
