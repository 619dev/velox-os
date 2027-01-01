# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from rehearse import record
from target.panel_fix import once


class TimingSelection(unittest.TestCase):
    def test_compiled_selection(self):
        # Exercise the same inline function used by the rebuilt dsi_panel_get_mode.
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        code = r"""
#include <stdbool.h>
#include <stdio.h>
#include "panel_timing.h"
int main(void) {
    int request, topology;
    unsigned cell;
    while (scanf("%d%u%d", &request, &cell, &topology) == 3) {
        bool match = velox_panel_timing(request, cell, &topology);
        printf("%d %d\n", match, topology);
    }
    return !feof(stdin);
}
"""
        inputs, expected = [], []
        for role, group in record("panel-modes").items():
            modes = group["timings"]
            size = 4 if role == "primary" else 5
            self.assertEqual([m["cell"] for m in modes], list(reversed(range(size))))
            self.assertEqual([m["hz"] for m in reversed(modes)], [60, 90, 120, 120, 120][:size])
            for request in range(-1, size+1):
                for config in (-1, 0, 1):
                    for m in modes:
                        inputs.append(f'{request} {m["cell"]} {config}\n')
                        selected = request == m["cell"]
                        expected.append(f'{int(selected)} {config if selected else -1}')
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / "timing"
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", str(include), "-x", "c",
                            "-", "-o", str(program)], input=code, text=True, check=True)
            rows = subprocess.check_output([str(program)], input="".join(inputs), text=True)
        self.assertEqual(rows.splitlines(), expected)

    def test_iris_pair(self):
        modes = record("panel-modes")
        self.assertEqual(set(modes), {"primary", "secondary"})
        for role, link in modes.items():
            for path in link["links"].values():
                self.assertEqual(record("panel-resources")["candidates"][path]["module"], "msm_drm")
            sizes = {f'{m["width"]}x{m["height"]}' for m in link["timings"]}
            idx = int(role == "secondary")
            self.assertEqual(sizes, set(record("display-status")["connectors"][idx]["modes"]))
        self.assertEqual(modes["secondary"]["timings"][1:], modes["primary"]["timings"])

    def test_source_drift(self):
        for text in ("", "old old"):
            self.assertRaises(ValueError, once, text, "old", "new")
