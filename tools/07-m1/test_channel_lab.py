# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from rehearse import record
from target import channel_lab


class ChannelLab(unittest.TestCase):
    def test_port_lifecycle(self):
        proof = record("channel-lab")
        self.assertTrue(proof["virtual_hardware"])
        self.assertEqual(proof["vendor_modules"], 81)
        for key in ("usb_verified", "physical_handshake_verified", "native_boot_verified", "adsp_started"):
            self.assertIs(proof[key], False)
        self.assertEqual(set(proof["cases"]), {"port", "version", "refused", "zero", "absent"})
        self.assertEqual(set(proof["cases"]), set(channel_lab.CASES))
        reasons = {"version": "PPM init failed (-107)", "refused": "ucsi_register failed rc=-107",
                   "zero": "ucsi_register failed rc=-19"}
        for case, result in proof["cases"].items():
            before, active, after = result["snapshots"]
            self.assertEqual(before, "VXSN before 1 0 0 0 1")
            self.assertEqual(active.endswith(" 1 0"), case == "port")
            self.assertEqual(after.startswith("VXSN after 1 0 1 "), case in ("port", "version"))
            if case == "port":
                self.assertEqual(after, "VXSN after 1 0 1 1 0")
            events = result["events"]
            lines = [before, *events[:-1], reasons.get(case, ""), active, *events[-1:],
                     "VXRP stop", after]
            log = "\n".join(lines)
            normal = record("loader-lab")["cases"]["normal"]
            with patch.object(channel_lab.loader_lab, "verify", return_value=normal) as check:
                self.assertEqual(channel_lab.verify(log, case), result)
                check.assert_called_once_with(log, "normal")
                for bad in (log+"\nVXCH created", log.replace(active, ""), log.replace(after, before),
                            log.replace(before, active), log+"\nVXSN active 1 1 1 1 0"):
                    self.assertRaises(ValueError, channel_lab.verify, bad, case)
                if events:
                    self.assertRaises(ValueError, channel_lab.verify, log.replace(events[1], ""), case)
