# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import patch

import init_rescue_check as checks
from boot_restore_loopback import transfer
from cold_return import Endpoint
from init_restore import BLOCK, PROFILES, QUERIES, SIZE, limits, replay
from rehearse import record
from test_fastboot_loopback import Peer, packet
from test_usb_watch import node


class InitRestoreTests(unittest.TestCase):
    def test_limits(self):
        state = record("fastboot")
        limits(state, dict(size=SIZE))
        for key, value in (("current-slot", "a"), ("unlocked", "no"), ("is-userspace", "yes"),
                           ("partition-size:init_boot_b", "0x900000"), ("max-download-size", "1024")):
            self.assertRaises(ValueError, limits, {**state, key:value}, dict(size=SIZE))

    def test_exchange(self):
        for missing in PROFILES:
            with tempfile.TemporaryDirectory() as tmp:
                raw = b"x"*(2*BLOCK)
                (Path(tmp)/"init_boot.img").write_bytes(raw)
                entry = dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())

                def fake(folder, name, data, *, receiver, expect_failure, slot, missing):
                    cmds = [("getvar:"+key).encode() for key in QUERIES]
                    cmds += [b"download:00002000", raw, b"flash:init_boot_b"]
                    peer = Peer(b"FB01"+b"".join(map(packet, cmds)))
                    trace = transfer(peer, name, len(raw), data["sha256"], receiver=receiver,
                                     slot=slot, missing=missing)
                    self.assertEqual(peer.responses.count(b"FAILGetVar"), sum(
                        k.split(":")[0] in missing for k in QUERIES))
                    self.assertEqual(peer.responses.endswith(packet(b"OKAY")), not expect_failure)
                    return trace
                self.assertEqual(replay(Path(tmp), entry, missing, fake), [False, False, True])

    def simulate(self, logical, instance=102):
        flags = iter(logical)

        def command(*args):
            if args == ("devices",):
                return CompletedProcess(args, 0, "private-id fastboot\n", "")
            self.assertEqual(args[:3], ("-s", "private-id", "getvar"))
            key = args[3]
            values = {**record("recovery-entry"), "partition-size:init_boot_b":"0x800000",
                      "has-slot:init_boot_b":None}
            val = next(flags) if key.startswith("is-logical:") else values[key]
            if val is None:
                return CompletedProcess(args, 1, "", "GetVar Variable Not found")
            return CompletedProcess(args, 0, "", f"{key}: {val}")
        return checks.preflight(("private-id", 678912, 102), command, lambda:[node(3, instance)])

    def test_preflight(self):
        self.assertEqual(self.simulate([None]*4)["missing"], ["has-slot", "is-logical"])
        self.assertEqual(self.simulate(["no"]*4)["missing"], ["has-slot"])
        self.assertRaises(ValueError, self.simulate, [None]*4, 103)
        for values in (["yes"], [None, "no"], [None, None, "no", "no"], ["no\nis-logical:init_boot_b: no"]):
            self.assertRaises(ValueError, self.simulate, values)
        for key in QUERIES:
            self.assertRaises(ValueError, checks.value, key, CompletedProcess([], 1, "", "timeout"))

    @patch("init_rescue_check.endpoint", return_value=Endpoint("private-id", 1, 2, "transport_id:5"))
    @patch("init_rescue_check.verify_return")
    @patch("init_rescue_check.observe")
    def test_pin(self, sample, verify, endpoint):
        def swapped(old, manifest, pinned):
            pinned("devices", "-l")
            return record("return-baseline")
        sample.side_effect = swapped
        for row in ("other device usb:2 transport_id:5", "private-id device usb:2 transport_id:6"):
            self.assertRaises(ValueError, checks.after_return, 0, {}, {}, lambda *args:row)

    @patch("init_rescue_check.endpoint", return_value=1)
    @patch("init_rescue_check.verify_return")
    @patch("init_rescue_check.observe")
    def test_return(self, sample, verify, endpoint):
        sample.return_value = record("return-baseline")
        self.assertTrue(checks.after_return(0, {}, {})["original_b_state_verified"])
        for field, value in (("state", "b_successful_with_drift"), ("gpt_exact", False),
                             ("b_checks_passed", False)):
            sample.return_value = {**record("return-baseline"), field:value}
            self.assertRaises(ValueError, checks.after_return, 0, {}, {})
        sample.return_value = record("return-baseline")
        endpoint.side_effect = [1,1,2]
        self.assertRaises(ValueError, checks.after_return, 0, {}, {})
