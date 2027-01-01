# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from rehearse import record
from target.vkms import validate


class VirtualDisplay(unittest.TestCase):
    def test_composed_output(self):
        log = """Linux version 6.1.174-velox-target test
Machine model: linux,dummy-virt
Load bootconfig: 232 bytes
Run /velox-init as init process
[drm] Initialized vkms 1.0
VXFRAME 12ab 5c3a9ce7
VXFRAME cdef f9d53695
VXFRAME done
reboot: Power down
"""
        self.assertEqual(validate(log), record("vkms"))
        for bad in (log.replace("f9d53695", "5c3a9ce7"), log.replace("VXFRAME done", ""),
                    log + "vblank timer overrun", log + "VXFRAME done\n",
                    log.replace("linux,dummy-virt", "qcom,pineapple")):
            self.assertRaises(ValueError, validate, bad)

    def test_scanout_bounds(self):
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        code = """
#include <assert.h>
#include "receipt_frame.h"
int main(void) {
    static uint32_t rows[3168][1456];
    unsigned pitch = sizeof(rows[0]);
    assert(!receipt_frame(rows, sizeof(rows)-1, pitch, 0));
    assert(!receipt_frame(rows, sizeof(rows), 0, 0));
    assert(!receipt_frame(rows, sizeof(rows), 5756, 0));
    assert(!receipt_frame(rows, sizeof(rows), pitch-1, 0));
    assert(!receipt_frame((char *)rows+1, sizeof(rows), pitch, 0));
    assert(receipt_frame(rows, sizeof(rows), pitch, 0x1234));
    for (unsigned y = 0; y < 3168; ++y) {
        assert(rows[y][1439] == 0x080e1b);
        for (unsigned x = 1440; x < 1456; ++x) assert(!rows[y][x]);
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "frame"
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-I", str(include), "-x", "c",
                            "-", "-o", str(binary)], input=code, text=True, check=True)
            subprocess.run([str(binary)], check=True)
