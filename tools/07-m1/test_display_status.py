# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from display_status import PANELS, analyze, probe
from rehearse import record


class DisplayTests(unittest.TestCase):
    def test_only_known_parameters_and_lengths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            panel = PANELS["AA545_P3"] + ":private"
            (root/"cmd").write_text("msm_drm.dsi_display0=" + panel + " serial=private\n")
            (root/"panel").write_text(panel)
            for idx, modes in enumerate(("1440x3168", "1440x3168\n1080x1660")):
                node = root/f"card0-DSI-{idx}"
                node.mkdir()
                (node/"status").write_text("connected\n")
                (node/"modes").write_text("1440x3168@120-private\n"+modes+"\n")
            (root/"splash_region").mkdir()
            (root/"splash_region/reg").write_bytes(struct.pack(">QQ", 2**34, 45088768))
            script = (probe().replace("/proc/cmdline", "./cmd")
                      .replace("/sys/module/msm_drm/parameters/dsi_display0", "./panel")
                      .replace("/sys/class/drm/", "./")
                      .replace("/sys/firmware/devicetree/base/reserved-memory", "."))
            def read():
                raw = subprocess.check_output(["sh", "-c", script], text=True, cwd=root)
                self.assertNotIn("private", raw)
                self.assertNotIn(str(2**34), raw)
                return analyze(raw)
            self.assertEqual(read(), record("display-status"))
            dump = root/"disp_rdump_region"
            dump.mkdir()
            self.assertEqual(read()["dump_state"], "unavailable")
            (dump/"reg").write_bytes(b"short")
            self.assertEqual(read()["dump_state"], "invalid")
            (dump/"reg").write_bytes(bytes(16))
            self.assertEqual(read()["dump_state"], "zero")
            for pos, relation in ((0, "contains"), (-1, "overlap"), (45088768, "separate")):
                (root/"disp_rdump_region/reg").write_bytes(struct.pack(">QQ", 2**34+pos, 4096))
                self.assertEqual(read()["relation"], relation)
            dump.rename(root/"disp_rdump_region@200")
            self.assertEqual(read()["relation"], "separate")
            dump.mkdir()
            self.assertEqual(read()["dump_state"], "ambiguous")
            (root/"panel").write_text("unrecognized-private")
            self.assertEqual(read()["module_panel"], "unknown")

    def test_invalid_samples(self):
        for value in ("", "mode 1440x3168\n", "connector connected\nmode private\n"):
            end = "regions 0 1 contains" if not value else "regions 1 1 contains"
            end += " single single"
            self.assertRaises(ValueError, analyze, "unknown\nunknown\n"+value+end)
