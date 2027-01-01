# SPDX-License-Identifier: AGPL-3.0-only
import json
import unittest

from rehearse import record
from target.panel_witness import Witness, decode
from target.vkms import GLYPHS


class PanelWitness(unittest.TestCase):
    token = "1234"*7+"00ba"
    command = f"bootconfig VELOX_RUN={token} VELOX_PANEL={token}"

    def test_one_observation(self):
        for sample, outcome in (("00BA", "match"), ("00ba", "match"), ("1234", "different"),
                                ("0OBA", "unreadable"), ("00ba\n", "unreadable"),
                                ("ba", "unreadable"), (self.token, "unreadable"), (None, "not_seen")):
            trial = Witness(self.token, self.command)
            result = trial.observe(sample)
            self.assertEqual(result.pop("observation"), outcome)
            self.assertFalse(any(result.values()))
            self.assertNotIn("00ba", json.dumps(result))
            self.assertRaises(ValueError, trial.observe, "00ba")

    def test_rehearsal_record(self):
        report = record("panel-sdk-synthetic")
        result = report["visual_rehearsal"]
        self.assertEqual(result, dict(synthetic_drm=True, glyphs_checked=16, observation="match",
                                     native_boot_verified=False, physical_visibility_verified=False,
                                     recovery_verified=False, usb_verified=False, flashable=False))
        self.assertEqual(report["synthetic_rebind"], result)
        self.assertFalse(report["cases"]["full-command"]["display_committed"])

    def test_unpaired_request(self):
        for bad in (self.command+" x", self.command[:-1]+"b", self.command.replace("PANEL", "USB"),
                    "VELOX_RUN=duplicate "+self.command, ""):
            self.assertRaises(ValueError, Witness, self.token, bad)

    def test_cells(self):
        bg = bytes.fromhex("1b0e0800")
        white = bytes.fromhex("fff6f000")
        strip = bytearray()
        for row in range(7):
            words = []
            for digit in "abcd":
                bits = GLYPHS[digit][row]
                words.append(b"".join((white if bits & mask else bg)*28 for mask in (16,8,4,2,1)))
            strip.extend((bg*56).join(words)*28)
        self.assertEqual(decode(strip), "abcd")
        self.assertRaises(ValueError, decode, strip[:-1])
        for offset in (0, 4*28*5, len(strip)-1):
            damaged = strip.copy()
            damaged[offset] ^= 1
            self.assertRaises(ValueError, decode, damaged)
        self.assertRaises(ValueError, decode, bg*(728*196))
