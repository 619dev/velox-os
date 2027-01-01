# SPDX-License-Identifier: AGPL-3.0-only
import subprocess
import tempfile
from pathlib import Path
import unittest

from trial_labels import analyze, observe, probe


class TrialLabelTests(unittest.TestCase):
    def test_exact_fields(self):
        token = "da"*16
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"cmdline").write_text(f"other=private VELOX_RUN={token} VELOX_RETURN={token}x\n")
            (root/"bootconfig").write_text(f'VELOX_PMSG = "{token}"\nfoo.VELOX_RUN = "{token}"\n')
            (root/"uptime").write_text("42.56 100.70\n")
            raw = subprocess.check_output(["sh", "-c", probe(token).replace("/proc/", "./")],
                                          cwd=root, text=True)
            self.assertEqual(raw, "2 1 0 0\n1 0 0 1\n42\n")
            result = analyze(raw)
            self.assertEqual(result["uptime_seconds"], 42)
            self.assertFalse(result["velox_pid1_verified"])

    def test_bad_input(self):
        for token in ("abc", None, "a"*32+";"):
            self.assertRaises(ValueError, observe, token, self.fail)
        for response in ("0 1 0 0\n0 0 0 0\n42", "1\n2\n3", "0 0 0 0\n0 0 0 0\nprivate"):
            self.assertRaises(ValueError, analyze, response)
