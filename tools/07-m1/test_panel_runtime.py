# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from panel_runtime import OUTPUTS, classify
from rehearse import record
from target.panel_command import selector_offset


class Runtime(unittest.TestCase):
    def test_outputs(self):
        counts = "1639 1 1 1321 111 1 0 0\n1798 160 1 1480 111 1 0 0\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i, state in enumerate(("enabled", "disabled")):
                d = root/f"card0-DSI-{i+1}"
                d.mkdir()
                (d/"status").write_text("connected\n")
                (d/"enabled").write_text(state+"\n")
            shell = OUTPUTS.replace("/sys/class/drm", tmp)
            def read():
                return classify(counts+subprocess.check_output(["sh", "-c", shell], text=True))
            self.assertEqual(read(), record("panel-position"))
            (d/"enabled").write_text("private\n")
            self.assertEqual(read()["outputs"], ["connected enabled", "connected unknown"])
            for invalid in ("private", "connected enabled extra", "connected disabled\n"*5):
                self.assertRaises(ValueError, classify, counts+invalid)

    def test_measured_replay(self):
        position = record("panel-position")
        self.assertEqual(selector_offset(position, record("bootarg-layout"), 111), 1320)
        replay = record("panel-sdk-position")
        baseline = record("panel-sdk-synthetic")
        self.assertTrue(replay.pop("crdroid_position_used"))
        self.assertFalse(baseline.pop("crdroid_position_used"))
        for row in replay["cases"].values():
            self.assertTrue(row.pop("crdroid_position_matched"))
            self.assertEqual(row.pop("modeled_selector_start"), 1409)
        self.assertEqual(replay, baseline)
