# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from android_console import CONSOLE, REGION
from pmsg_receipt import FILE, expected
from rehearse import record
from trial_evidence import analyze, observe, probe

LABEL = "ab"*16
MISSING = "VXREAD current missing\nVXCONSOLE begin\n00 04 00 00\nmissing\nVXCONSOLE end"


class TrialEvidence(unittest.TestCase):
    def test_partial_samples(self):
        self.assertEqual(analyze(MISSING, LABEL)["correlation"], "missing")
        self.assertEqual(analyze(MISSING.replace("current missing", "current match"), LABEL)["correlation"],
                         "pmsg_only")
        for bad in (MISSING+"\nextra", MISSING.replace("04", "08"),
                    MISSING.replace("current", "stale"), MISSING.replace("VXCONSOLE end", "")):
            self.assertRaises(ValueError, analyze, bad, LABEL)
        self.assertRaises(ValueError, observe, "x", self.fail)

    def test_combined_shell(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base/"mounts").write_text("pstore /sys/fs/pstore pstore rw 0 0\n")
            (base/"capacity").write_bytes((0x40000).to_bytes(4, "big"))
            (base/"console").write_text(
                f"Kernel command line: VELOX_RUN={LABEL} VELOX_RETURN={LABEL} VELOX_PMSG={LABEL} reboot=w\n"
                f"VELOX07 waffle pid1 root-ro worker-ready run={LABEL}\nreboot: Restarting system\n")
            script = (probe(LABEL).replace("/proc/mounts", "./mounts")
                      .replace(REGION+"/console-size", "./capacity").replace(CONSOLE, "./console")
                      .replace(FILE, "./message").replace("[ -x /sys/fs/pstore ]", "[ -x . ]"))
            if sys.platform == "darwin":
                script = script.replace("stat -c %s", "stat -f %z")
            def run(cmd):
                return subprocess.run(["/bin/sh", "-c", cmd], cwd=folder, capture_output=True,
                                      text=True, timeout=5)
            for data, case in ((None, "console_only"), (expected(LABEL), "both"),
                               (expected("cd"*16), "inconsistent")):
                if data:
                    (base/"message").write_text(data)
                result = run(script)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn(LABEL, result.stdout)
                report = analyze(result.stdout, LABEL)
                self.assertEqual(report["correlation"], case)
                self.assertFalse(report["native_boot_verified"])
            self.assertNotEqual(run(script.replace("after=$(read_receipt)", "after=missing")).returncode, 0)

    def test_same_address_different_damage(self):
        for name in ("strict-loopback", "warm-loopback"):
            sample = record(name)["virtual_boot"]["partial_retention"]
            for key, msg, stale, console in (("pmsg_damaged", "other", "other", True),
                                              ("pmsg_lost", "missing", "missing", True),
                                              ("console_lost", "match", "other", False)):
                self.assertEqual(sample[key], dict(current=msg, stale=stale,
                                 previous_console_matched=console, cache_clean_observed=console))
