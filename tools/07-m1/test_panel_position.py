# SPDX-License-Identifier: AGPL-3.0-only
import subprocess
import unittest

from bootarg_layout import ANCHORS
from builtin.check import digest
from panel_args import patterns
from panel_position import analyze, probe
from rehearse import record
from target.image_v4 import encode, trial_payload
from target.panel_capture import unpack
from target.panel_command import layout
from target.panel_lab import synthetic_primary
from test_image_v4 import image, flip

TOKEN = "ac"*16
VENDOR = ANCHORS["vendor"]
TAGGED = VENDOR+" VELOX_RUN="+TOKEN+" VELOX_PANEL="+TOKEN
PRIMARY, _ = patterns(record("panel-live")["selectors"], record("panel-modes"))
SELECTOR = "msm_drm.dsi_display0="+synthetic_primary(PRIMARY)


class PanelPosition(unittest.TestCase):
    def sample(self, arg):
        cmd = probe().split("} | ", 1)[1]
        raw = subprocess.check_output(["sh", "-c", cmd], text=True, input=arg+"\n"+"x "+arg+"\n")
        self.assertNotIn("AB12cd34", raw)
        self.assertNotIn("0123456789ABCDEF", raw)
        return analyze(raw)

    def test_tokens(self):
        dt = self.sample("a  b\t"+SELECTOR+"  tail")["chosen"]
        self.assertEqual((dt["start"], dt["size"], dt["matching"]), (6, 111, 1))
        self.assertEqual(self.sample(SELECTOR+" "+SELECTOR)["proc"]["count"], 2)
        self.assertEqual(self.sample('a="quoted" '+SELECTOR)["proc"]["quoted_tokens"], 1)
        self.assertEqual(self.sample("-- "+SELECTOR)["chosen"]["count"], 0)
        for wrong in (SELECTOR.replace("msm_drm", "msm-drm"), SELECTOR+"x",
                      SELECTOR.replace("89ABCDEF", "89ABCDEG")):
            self.assertEqual(self.sample(wrong)["chosen"]["matching"], 0)
        for bad in ("", "1 1 0 0 0 0 0 0\n2 1 0 0 0 1 0 0", "1 2 private\ntext"):
            self.assertRaises(ValueError, analyze, bad)

    def test_shift(self):
        anchors = record("bootarg-layout")
        board = ANCHORS["board"].ljust(771) + ANCHORS["board_end"]
        config = ('CONFIG_CMDLINE="console=ttynull rdinit=/velox-init"\n'
                  'CONFIG_CMDLINE_EXTEND=y\nCONFIG_PANIC_TIMEOUT=-1')
        pos = self.sample(" "*1240+SELECTOR+" "*(1639-1240-len(SELECTOR)))
        pos["proc"].update(length=1798, chosen_at=160, start=1400)
        def place():
            return layout(board, VENDOR, TAGGED, SELECTOR, anchors, config, position=pos)

        args, budget = place()
        self.assertEqual(args.index(SELECTOR), 1240+len(TAGGED)-len(VENDOR))
        self.assertTrue(budget["crdroid_position_matched"])
        self.assertFalse(budget["physical_order_verified"])
        for k in pos["proc"]:
            pos["proc"][k] += 1
            self.assertRaises(ValueError, place)
            pos["proc"][k] -= 1
        for start in (1, 782, 1492, 1603):
            pos["chosen"]["start"] = start
            pos["proc"]["start"] = start + 159
            self.assertRaises(ValueError, place)

    def test_capture(self):
        kernel = image()
        plain = encode(kernel, 123)
        report = dict(kernel_bytes=len(kernel), kernel_sha256=digest(kernel),
                      transport=dict(payload_bytes=len(plain), untagged_sha256=digest(plain)))
        captured = trial_payload(plain, TOKEN, panel_id=TOKEN)
        self.assertEqual(unpack(TOKEN, captured, report, VENDOR), (TOKEN, kernel, TAGGED))
        for bad in (plain, captured[:-1], captured+b"x", trial_payload(plain, TOKEN),
                    flip(captured, 44), flip(captured, 4096), flip(captured, 1579)):
            self.assertRaises(ValueError, unpack, TOKEN, bad, report, VENDOR)

    def test_loopback(self):
        report = record("panel-sdk-synthetic")
        candidate = record("panel-key-candidate")
        self.assertTrue(report["loopback_only"] and report["virtual_hardware"])
        for flag in ("crdroid_position_used", "native_boot_verified", "phone_contacted", "flashable"):
            self.assertFalse(report[flag])
        for field in ("kernel_sha256", "transport", "external_bytes"):
            self.assertEqual(report[field], candidate[field])
        selected = report["cases"]["full-command"]
        self.assertEqual(selected, candidate["cases"]["full-command"])
        self.assertEqual(report["cases"]["full-bad-sn"],
                         dict(selected, project_observed=False, outcome="reject panel selection"))
