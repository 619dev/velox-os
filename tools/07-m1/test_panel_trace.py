# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from panel_console import analyze, probe, REGION, CONSOLE
from target.panel_trace import GROUPS, PREFIX, STAGE, STEPS, filter_console


class TraceTests(unittest.TestCase):
    label = "ab"*16

    def setUp(self):
        self.steps = [f"[   1.2][ T1] {STAGE}{step} run={self.label}\n" for step in STEPS]
        self.end = f"{PREFIX}reject panel suppliers run={self.label}\n"
        self.full = "".join(self.steps)+self.end

    def test_each_outcome_has_a_distinct_category(self):
        seen = set()
        self.assertLess(len(probe(self.label)), 4096)
        for i, group in enumerate(GROUPS):
            for result, code in group.items():
                self.assertNotIn(code, seen)
                seen.add(code)
                raw = "".join(self.steps[:i+1])+PREFIX+result+" run="+self.label+"\n"
                self.assertEqual(filter_console(raw, self.label), "terminal-"+code)

    def test_prefix(self):
        for i, step in enumerate(STEPS):
            self.assertEqual(filter_console("".join(self.steps[:i+1]), self.label), "partial-"+step)
        self.assertEqual(filter_console(self.full, self.label), "terminal-suppliers")
        self.assertEqual(filter_console("unrelated\n", self.label), "absent")

    def test_ambiguous(self):
        for raw in (self.full+self.full, self.end, self.steps[1], self.full+self.steps[0],
                    self.full.replace("worker", "platform"), self.full.replace("suppliers", "slot"),
                    self.full.replace(self.label, "0"*32, 1), self.full[:-3],
                    self.full.replace("dispatch", "dispatch VELOX07 ")):
            self.assertEqual(filter_console(raw, self.label), "ambiguous")
        for bad in ("invalid", None, "a"*31+";"):
            self.assertRaises(ValueError, probe, bad)

    def test_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"mounts").write_text("pstore /sys/fs/pstore pstore rw 0 0\n")
            (base/"capacity").write_bytes((262144).to_bytes(4, "big"))
            script = (probe(self.label).replace("/proc/mounts", "./mounts")
                      .replace(REGION+"/console-size", "./capacity").replace(CONSOLE, "./console")
                      .replace("[ -x /sys/fs/pstore ]", "[ -x . ]"))
            for raw, status in ((None, "missing"), (self.full, "terminal-suppliers"),
                                (self.full.replace("reject panel suppliers", "panel committed"),
                                 "terminal-committed"), (self.steps[0], "partial-platform")):
                if raw:
                    (base/"console").write_text("sensitive\n"+raw)
                output = subprocess.check_output(["/bin/sh", "-c", script], cwd=tmp, text=True)
                self.assertNotIn("sensitive", output)
                self.assertNotIn(self.label, output)
                report = analyze(output)
                self.assertEqual(report["checkpoint"], status)
                self.assertFalse(report["physical_display_verified"] or report["boot_verified"])

    def test_inconsistent_probe(self):
        for body in ("3\npartial-worker\n5", "0\nabsent\n0", "3\nunknown\n3", "missing\nextra"):
            self.assertRaises(ValueError, analyze, "00 04 00 00\n"+body)
