# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from panel_offline import sdk_line
from panel_return import analyze, probe
from rehearse import record


class PanelReturn(unittest.TestCase):
    def test_header(self):
        token = "ab"*16
        line = f"VELOX_RUN={token} VELOX_PANEL={token}"
        def image(s):
            return bytes(44)+s.encode().ljust(1536, b"\0")
        self.assertEqual(sdk_line(image(line)), line)
        for wrong in ("", line[:-1]+"0", "vendor "+line, line+" reboot=w", line+"\0extra"):
            self.assertRaises(ValueError, sdk_line, image(wrong))

    def test_return(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            token = "12"*16
            (root/"uptime").write_text("65.03 0\n")
            (root/"cmdline").write_text("bootconfig\n")
            (root/"bootconfig").write_text('androidboot.slot_suffix = "_b"\n')
            script = probe(token).replace("/proc/", tmp+"/").replace("/sys/fs/pstore", tmp)
            def read():
                raw = subprocess.check_output(["sh", "-c", script], text=True)
                self.assertNotIn(token, raw)
                return analyze(raw)
            sample = record("panel-visit-03")["return_sample"]
            self.assertEqual(read(), {k: sample[k] for k in ("uptime_seconds", "cmdline", "bootconfig", "console")})
            (root/"cmdline").write_text("VELOX_RUN="+token+" VELOX_PANEL="+token)
            (root/"bootconfig").write_text('VELOX_PANEL = "'+token+'"')
            (root/"console-ramoops-0").write_text("VELOX07 waffle pid1 reject panel suppliers run="+token+
                                                   "\nwatchdog\nKernel panic\n")
            result = read()
            self.assertEqual(result["cmdline"], dict(run=1, panel=1))
            self.assertEqual(result["bootconfig"], dict(run=0, panel=1))
            self.assertEqual(result["console"], dict(panel_markers=1, panic=1, watchdog=1))
        self.assertRaises(ValueError, probe, "bad")
        self.assertRaises(ValueError, analyze, "6\n0 0\n0 0\nprivate")

    def test_visit(self):
        visit = record("panel-visit-03")
        self.assertEqual(visit["payload_bytes"], record(visit["candidate"])["transport"]["payload_bytes"])
        self.assertEqual(visit["attempts"], 1)
        self.assertEqual(visit["visual_observation"], "not_seen")
        for key in ("kernel_entry_verified", "display_verified", "native_boot_verified", "writes_excluded", "flash_ready"):
            self.assertIs(visit[key], False)
