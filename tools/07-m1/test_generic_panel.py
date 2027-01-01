# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch

from target.panel_session import check
from target.panel_witness import Witness

from target.generic_panel import CASES, verify


class GenericPanelTests(unittest.TestCase):
    files = ["/lib/modules/first.ko", "/lib/modules/last.ko", "/panel.ko"]

    def log(self, case):
        msg = CASES[case]
        lines = ["Run /init as init process"]
        if case in ("project-match", "gpio-stop", "project-other"):
            lines += ["VXIRIS checked 6", "VXBOARD loaded "+self.files[0], "VXPANEL key early",
                      "VXBOARD loaded "+self.files[1]]
            if case == "project-other":
                lines += ["get_project:22824,"]
            else:
                lines += ["get_project:22825,", "VXPANEL key ready"]
        lines += ["VELOX07 waffle pid1 "+msg, "VELOX07 "+msg, "reboot: Power down"]
        return "\n".join(lines)+"\n"

    def test_display_path(self):
        for mode in ("project-match", "gpio-stop", "project-other"):
            raw = self.log(mode)
            self.assertEqual(verify(raw, mode, self.files), 2)
            for altered in (raw.replace("VXIRIS checked 6", ""), raw.replace("key early",""),
                            raw.replace("get_project:", "other:"), raw.replace("first.ko","last.ko"),
                            raw.replace("Run /init", "Run /velox-init"), raw+"panel committed",
                            raw+"VXBOARD loaded /panel.ko\n", raw+"WARNING: bad\n", raw+raw):
                self.assertRaises(ValueError, verify, altered, mode, self.files)

    def test_preload_rejection(self):
        for mode in ("damaged", "bad-sn", "storage", "override", "wrong-slot"):
            raw = self.log(mode)
            self.assertEqual(verify(raw, mode, self.files), 0)
            self.assertRaises(ValueError, verify, raw+"VXBOARD loaded x\n", mode, self.files)
            self.assertRaises(ValueError, verify, raw+"VXIRIS checked 6\n", mode, self.files)

    def test_generic_observation(self):
        with patch("target.panel_session.load", return_value="a"*28+"1b2c") as load:
            witness = Witness.from_generic("build")
            load.assert_called_once_with("build")
            result = witness.observe("1B2C")
            self.assertEqual(result.pop("observation"), "match")
            self.assertFalse(any(result.values()))
            self.assertRaises(ValueError, witness.observe, "1B2C")
        for bad in ("", None, "A"*32):
            with patch("target.panel_session.load", return_value=bad):
                self.assertRaises(ValueError, Witness.from_generic, "build")

    def test_reject_other_image(self):
        for data in ({}, {"image_sha256":"0"*64, "label":"a"*32}):
            self.assertRaises(ValueError, check, bytes(8<<20), data)

    def test_silent(self):
        raw = "VELOX07 waffle pid1 reject panel suppliers\nreboot: Power down\n"
        self.assertIsNone(verify(raw, "silent", self.files))
        self.assertRaises(ValueError, verify, raw.replace("suppliers", "project"), "silent", self.files)
