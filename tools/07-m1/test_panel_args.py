# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from panel_args import NAMES, probe, analyze


class PanelArgs(unittest.TestCase):
    def test_no_identity_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            primary = NAMES["AA545_P3"] + ":config0:timing1:PanelID-0xABCD1234"
            secondary = NAMES["AA545_P3_second"] + ":private"
            (root/"cmd").write_text("private msm_drm.dsi_display0=" + primary +
                                    " msm_drm.dsi_display1=" + secondary + "\n")
            (root/"dsi_display0").write_text(primary + "\n")
            (root/"dsi_display1").write_text("different-private\n")
            script = probe().replace("/proc/cmdline", "./cmd").replace("/sys/module/msm_drm/parameters/", "./")
            raw = subprocess.check_output(["sh", "-c", script], text=True, cwd=root)
            self.assertNotIn("ABCD1234", raw)
            self.assertNotIn("private", raw)
            report = analyze(raw)
            self.assertEqual(report["0"], dict(panel="AA545_P3", param_matches=True,
                                               fields=["config0", "timing1", "id8"]))
            self.assertEqual(report["1"], dict(panel="AA545_P3_second", param_matches=False, fields=["unknown"]))
            self.assertRaises(ValueError, analyze, raw.replace("id8", "ABCD1234"))
