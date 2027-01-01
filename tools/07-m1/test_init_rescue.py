# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import json
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import patch

from boot_backup import PARTS
from entry import KEYS
from init_rescue import QUERIES, SIZE, check, inspect, source
from rehearse import record
from test_usb_watch import node


class RescueTests(unittest.TestCase):
    def setUp(self):
        self.calls = []

    def command(self, *args):
        self.calls.append(args)
        if args == ("devices",):
            return CompletedProcess(args, 0, "private-id fastboot\n", "")
        self.assertEqual(args[:3], ("-s", "private-id", "getvar"))
        key = args[3]
        self.assertIn(key, KEYS+QUERIES)
        values = dict(record("recovery-entry"))
        values.update({"partition-size:init_boot_b": "0x800000", "has-slot:init_boot_b": None,
                       "is-logical:init_boot_b": "no"})
        if values[key] is None:
            return CompletedProcess(args, 1, "", "GetVar Variable Not found")
        return CompletedProcess(args, 0, "", f"{key}: {values[key]}")

    def test_already_in_bootloader(self):
        result = inspect(self.command, lambda: [node(3)])
        self.assertEqual(result["missing"], ["has-slot"])
        self.assertNotIn("private-id", json.dumps(result))
        self.assertEqual([c[3] for c in self.calls if len(c) == 4],
                         list((KEYS+QUERIES)*2 + KEYS))

    def test_change_before_second_getvar(self):
        def scan():
            return [node(3, 101 if any(len(c) == 4 for c in self.calls) else 100)]
        self.assertRaises(ValueError, inspect, self.command, scan)
        self.assertEqual(sum(len(c) == 4 for c in self.calls), 1)

    def test_non_usb_selector(self):
        serial = "tcp:127.0.0.1:7777"
        def devices(*args):
            self.assertEqual(args, ("devices",))
            return CompletedProcess(args, 0, serial+" fastboot\n", "")
        self.assertRaises(ValueError, inspect, devices,
                          lambda: [dict(node(3), **{"USB Serial Number": serial})])

    @patch("init_rescue.sdk")
    def test_damage_before_sdk(self, sdk):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            image, manifest = folder/"init_boot.img", folder/"manifest.json"
            for path in (manifest, image):
                path.touch(mode=0o600)
            data = bytes(SIZE)
            image.write_bytes(data)
            images = dict.fromkeys(PARTS)
            images["init_boot"] = dict(size=SIZE, sha256=hashlib.sha256(data).hexdigest())
            manifest.write_text(json.dumps(dict(slot="b", build=record("receipt")["build"], images=images)))
            self.assertRaises(ValueError, source, folder)
            with image.open("r+b") as stream:
                stream.write(b"X")
            self.assertRaisesRegex(ValueError, "different rescue image", check, folder, usb=True)
            image.chmod(0o644)
            self.assertRaisesRegex(ValueError, "private file", check, folder, usb=True)
        sdk.assert_not_called()

    @patch("init_rescue.inspect")
    @patch("init_rescue.replay", return_value=[False, False, True])
    @patch("init_rescue.sdk")
    @patch("init_rescue.source", return_value=(bytes(SIZE), {}))
    def test_offline_and_observed_profiles(self, load, sdk, replay, query):
        sdk.return_value = CompletedProcess([], 0, record("fastboot-loopback")["client"], "")
        self.assertEqual(check(None)["simulated_profiles"], 4)
        query.assert_not_called()
        query.return_value = {"missing": ["is-logical"]}
        self.assertEqual(check(None, usb=True)["simulated_profiles"], 1)
        self.assertEqual(replay.call_args.args[-1], ("is-logical",))
        replay.return_value = [False, True, True]
        self.assertRaises(ValueError, check, None)
