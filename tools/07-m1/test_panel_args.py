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

    def test_live_shape(self):
        from rehearse import record
        from panel_args import patterns
        modes = record("panel-modes")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            primary = NAMES["AA545_P3"] + ":PanelID-0xABCD1234:PanelSN-0x0123456789AbCdEf:"
            arg = "msm_drm.dsi_display0=" + primary
            (root/"cmd").write_text(arg + "\n")
            (root/"dsi_display0").write_text(primary + "\n")
            (root/"dsi_display1").write_text("\n")
            script = probe().replace("/proc/cmdline", "./cmd").replace("/sys/module/msm_drm/parameters/", "./")
            def sample():
                raw = subprocess.check_output(["sh", "-c", script], text=True, cwd=root)
                self.assertNotIn("ABCD1234", raw)
                self.assertNotIn("0123456789", raw)
                return analyze(raw)
            report = sample()
            self.assertEqual(report, record("panel-live")["selectors"])
            self.assertEqual(patterns(report, modes),
                             [NAMES["AA545_P3"]+":PanelID-0x########:PanelSN-0x################:", ""])
            for suffix in (" msm_drm.dsi_display1=", " msm_drm.dsi_display1=private"):
                (root/"cmd").write_text(arg + suffix + "\n")
                self.assertRaises(ValueError, patterns, sample(), modes)
            for bad in (primary[:-1], primary[:-2]+":", primary+"config0", primary.replace("PanelSN", "Other")):
                (root/"cmd").write_text("msm_drm.dsi_display0=" + bad + "\n")
                (root/"dsi_display0").write_text(bad + "\n")
                self.assertRaises(ValueError, patterns, sample(), modes)

    def test_reviewed_templates(self):
        from panel_args import patterns
        from rehearse import record
        modes = record("panel-modes")
        pair = "AA545_P3 equal config1 id8 timing3\nAA545_P3_second equal config0 timing4"
        self.assertEqual(patterns(analyze(pair), modes),
                         [NAMES["AA545_P3"]+":config1:PanelID-0x########:timing3",
                          NAMES["AA545_P3_second"]+":config0:timing4"])
        for source, replacement in (("id8", "id8 id8"), ("timing3", "timing4"), ("timing3", "timing03"),
                                    ("config1", "config2"), ("id8", "unknown"), ("equal", "different"),
                                    ("config0", "config0 config1"), ("timing4", ""), ("_second", "")):
            self.assertRaises(ValueError, patterns, analyze(pair.replace(source, replacement)), modes)

    def test_runtime_ids(self):
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        code = r"""
#include <assert.h>
#include <stdio.h>
#include "panel_selection.h"
#define FIRST "panel:config1:PanelID-0x########:timing3"
#define SECOND "secondary:timing4:config0:PanelID-0x########"
int main(void) {
    char line[4096], pair[2][512];
    while (fgets(line, sizeof line, stdin)) {
        if (!panel_pair(line, FIRST, SECOND, pair)) { puts("rejected"); continue; }
        assert(!strcmp(pair[0], "panel:config1:PanelID-0xAB12cd34:timing3"));
        assert(!strcmp(pair[1], "secondary:timing4:config0:PanelID-0x01234567"));
        puts("ok");
    }
    return 0;
}
"""
        first = "msm_drm.dsi_display0=panel:config1:PanelID-0xAB12cd34:timing3"
        second = "msm_drm.dsi_display1=secondary:timing4:config0:PanelID-0x01234567"
        pair = first + " " + second
        valid = [pair, second+" "+first, pair+" -- "+second]
        invalid = [pair.replace("AB12cd34", s) for s in (
            "AB12cd3Z", "AB12cd3", "AB12cd345", "########", "AB12cd34:sim-swte", "AB12cd34 x=y")]
        invalid += [first, second, first+" -- "+second, pair+" "+second,
                    pair.replace("config1", "config0"), pair.replace("timing4", "timing3"),
                    pair.replace("01234567", "0123456!"), pair+" msm-drm.dsi_display0=bad"]
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp)/"selection"
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", str(include), "-x", "c",
                            "-", "-o", str(program)], input=code, text=True, check=True)
            rows = subprocess.check_output([str(program)], input="\n".join(valid+invalid)+"\n", text=True)
        self.assertEqual(rows.splitlines(), ["ok"]*len(valid)+["rejected"]*len(invalid))

    def test_primary_without_override(self):
        from rehearse import record
        from panel_args import patterns
        import json
        primary, secondary = patterns(record("panel-live")["selectors"], record("panel-modes"))
        self.assertEqual(secondary, "")
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        code = r"""
#include <stdio.h>
#include "panel_selection.h"
int main(void) {
    char line[4096], pair[2][512];
    while (fgets(line, sizeof line, stdin)) {
        memset(pair, 'x', sizeof pair);
        if (!panel_pair(line, TEMPLATE, "", pair)) { puts("rejected"); continue; }
        if (pair[1][0]) return 1;
        puts(pair[0]);
    }
}
""".replace("TEMPLATE", json.dumps(primary))
        value = primary.replace("#"*16, "fedcba9876543210").replace("#"*8, "0123AbCd")
        arg = "msm_drm.dsi_display0=" + value
        valid = [arg, arg+" -- msm_drm.dsi_display1=ignored"]
        invalid = ["", arg[:-1], arg+"sim-swte", arg+" "+arg, arg+" msm_drm.dsi_display1=",
                   arg+" msm-drm.dsi_display1=x", arg.replace("fedc", "fed!"), arg.replace("0123", "0xyz"),
                   arg.replace("PanelSN", "PanelID"), arg.replace(value, primary)]
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp)/"select"
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", str(include), "-x", "c",
                            "-", "-o", str(binary)], input=code, text=True, check=True)
            rows = subprocess.check_output([str(binary)], input="\n".join(valid+invalid)+"\n", text=True)
        self.assertEqual(rows.splitlines(), [value]*len(valid)+["rejected"]*len(invalid))
