# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from bootarg_layout import ANCHORS, analyze, observe, probe
from rehearse import record
from target.strict_capture import board_line


class LayoutTests(unittest.TestCase):
    def test_only_counts_and_positions(self):
        data = record("bootarg-layout")
        vendor = ANCHORS["vendor"]
        board = ANCHORS["board"].ljust(771) + ANCHORS["board_end"]
        line = board_line(board, vendor, vendor + " VELOX_RUN=sample", data)
        self.assertEqual(line.index("init=/init"), 1602 + len(" VELOX_RUN=sample"))
        chosen = line.replace(" VELOX_RUN=sample", "").replace(" "*12, " private=abc", 1)
        with tempfile.TemporaryDirectory() as tmp:
            dt, proc = Path(tmp)/"dt", Path(tmp)/"proc"
            dt.write_bytes(chosen.encode() + bytes(1))
            proc.write_text("console=ttynull".ljust(159) + chosen + "\n")
            command = probe().replace("/sys/firmware/devicetree/base/chosen/bootargs", str(dt))
            raw = subprocess.check_output(["sh", "-c", command.replace("/proc/cmdline", str(proc))],
                                          text=True)
        self.assertNotIn("private", raw)
        self.assertEqual(analyze(raw), data)
        for bad in (raw+"0", raw.replace("1639", "1640"), raw.replace("1603", "1639"),
                    raw.replace("1798", "private")):
            self.assertRaises(ValueError, analyze, bad)
        self.assertRaises(ValueError, board_line, board+"x", vendor, vendor+" VELOX_RUN=a", data)

    def test_wrong_model_before_root(self):
        def run(*args):
            if args[0] == "devices":
                return "test device usb:1 transport_id:1"
            self.assertEqual(args[-1], "ro.product.model")
            return "wrong"
        self.assertRaises(ValueError, observe, run)
