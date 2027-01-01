# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from bootarg_layout import ANCHORS
from rehearse import record
from target.panel_command import layout, verify

LABEL = "ab"*16
TAG = "VELOX_RUN="+LABEL+" VELOX_PANEL="+LABEL


class DisplayCommand(unittest.TestCase):
    def test_preserve_measured_offsets(self):
        config = ('CONFIG_CMDLINE="console=ttynull rdinit=/velox-init"\n'
                  'CONFIG_CMDLINE_EXTEND=y\nCONFIG_PANIC_TIMEOUT=-1')
        board = ANCHORS["board"].ljust(771) + ANCHORS["board_end"]
        vendor = ANCHORS["vendor"]
        tagged = vendor+" "+TAG
        observed = record("bootarg-layout")
        selectors = "msm_drm.dsi_display0=primary:config1:timing3 msm_drm.dsi_display1=secondary:timing4"

        def make(opts, header=tagged):
            return layout(board, vendor, header, opts, observed, config)

        line, budget = make(selectors)
        self.assertEqual(len(line), 1639+1+len(TAG))
        self.assertEqual(line.index("init=/init"), 1602+1+len(TAG))
        self.assertEqual(line.index(selectors), len(board)+2+len(tagged))
        self.assertEqual(budget["spare_bytes"]+budget["modeled_bytes"], 2047)
        for bad in ("", selectors+" panic=1", selectors+"x"*800, selectors+" --", selectors+" "+selectors):
            self.assertRaises(ValueError, make, bad)
        self.assertRaises(ValueError, make, selectors, tagged[:-1]+"f")

    def test_wrapped_log(self):
        marker = "VELOX07 waffle pid1 reject panel suppliers run="+LABEL
        full = "console=ttynull   "+TAG+" init=/init ro"
        log = ("Kernel command line: console=ttynull \\\nKernel command line: "+TAG+
               " init=/init ro\nKE Project:22825,\nget_project:22825,\n"+marker+"\nreboot: Power down\n")
        self.assertFalse(verify(log, full, LABEL, "reject panel suppliers")["serial"])
        for bad in (log.replace("\\", ""), log.replace("ro\n", "\n"), log+marker, log.replace("22825", "22824"),
                    log.replace(LABEL, "f"*32), log+"Kernel panic", log+"Kernel command line: extra"):
            self.assertRaises(ValueError, verify, bad, full, LABEL, "reject panel suppliers")

    def test_silent_replays(self):
        cases = record("panel-board")["cases"]
        for name, project, status in (("full-command", True, "reject panel suppliers"),
                                      ("full-unexpected-secondary", False, "reject panel selection")):
            case = cases[name]
            self.assertEqual(case["outcome"], status)
            self.assertEqual(case["project_observed"], project)
            self.assertFalse(case["serial"] or case["display_committed"] or case["physical_order_verified"]
                             or case["selector_positions_verified"])
            self.assertEqual(case["modeled_bytes"], 1905)
            self.assertEqual(case["spare_bytes"], 142)
            self.assertTrue(case["terminal_psci_smc"])
            self.assertEqual(case["qmp_reason"], "guest-shutdown")
            self.assertGreaterEqual(case["command_lines"], 2)
