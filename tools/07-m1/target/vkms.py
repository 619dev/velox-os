# SPDX-License-Identifier: AGPL-3.0-only
"""Verify both composed VKMS frames against independent ARGB16161616 reference rows."""
import json
from pathlib import Path
import subprocess
import secrets
import re
import zlib

from builtin.check import digest
from device import require
from target.fixture import COMMAND
from target.usb_entry import record

GLYPHS = {
    "0": [14, 17, 19, 21, 25, 17, 14], "3": [30, 1, 1, 14, 1, 1, 30],
    "4": [2, 6, 10, 18, 31, 2, 2], "5": [31, 16, 16, 30, 1, 1, 30],
    "6": [14, 16, 16, 30, 17, 17, 14], "7": [31, 1, 2, 4, 8, 8, 8],
    "8": [14, 17, 17, 14, 17, 17, 14], "9": [14, 17, 17, 15, 1, 1, 14],
    "1": [4, 12, 4, 4, 4, 4, 14], "2": [14, 17, 1, 2, 4, 8, 31],
    "a": [14, 17, 17, 31, 17, 17, 17], "b": [30, 17, 17, 30, 17, 17, 30],
    "c": [15, 16, 16, 16, 16, 16, 15], "d": [30, 17, 17, 17, 17, 17, 30],
    "e": [31, 16, 16, 30, 16, 16, 31], "f": [31, 16, 16, 30, 16, 16, 16],
}



def reference(code):
    def pixel(rgb):
        return bytes([255, 255] + [v for v in bytes.fromhex(rgb) for _ in range(2)])

    bg, left, right, ink = map(pixel, ("080e1b", "33e5ce", "73a8ff", "f0f6ff"))
    crc = 0xffffffff
    for y in range(3168):
        row = bytearray(bg * 1440)
        if 1110 <= y < 1610:
            low = max(0, 166 - (y-1110)//2)
            high = 336 - (y-1110)//2
            row[(720-high)*8:(720-low)*8] = left * (high-low)
            row[(720+low)*8:(720+high)*8] = right * (high-low)
        if 1810 <= y < 2006:
            for i, digit in enumerate(code):
                bits = GLYPHS[digit][(y-1810)//28]
                for col in range(5):
                    if bits & (16 >> col):
                        x = 356 + i*196 + col*28
                        row[x*8:(x+28)*8] = ink*28
        crc = zlib.crc32(row, crc)
    return f"{crc ^ 0xffffffff:08x}"


def validate(log, label, *, config_bytes=232, rebind=False):
    require(not any(x in log for x in ("Kernel panic", "Oops:", "BUG:", "WARNING:", "timer overrun",
                                        "Unknown symbol", "CFI failure", "module verification failed")),
            "virtual display failure")
    require(re.fullmatch("[0-9a-f]{32}", label), "invalid run")
    first, second = label[-8:-4], label[-4:]
    require(first != second, "identical frame numbers")
    frames = {code: reference(code) for code in (first, second)}
    expected = [f"VXFRAME atomic {first} {frames[first]}", "VXFRAME non-DSI rejected",
                f"VXFRAME invalid rejected {frames[first]}",
                "VXFRAME mode preserved", f"VXFRAME atomic {second} {frames[second]}", "VXFRAME done"]
    if rebind:
        expected.insert(2, f"VXFRAME rebound {frames[first]}")
    require([s for s in log.splitlines() if s.startswith("VXFRAME")] == expected, "wrong output")
    markers = ["Linux version 6.1.174-velox-target ", "Machine model: linux,dummy-virt",
               f"Load bootconfig: {config_bytes} bytes", "Run /velox-init as init process",
               "[drm] Initialized vkms ", *expected, "reboot: Power down"]
    require(log.count(" as init process") == 1 and all(log.count(m) == 1 for m in markers)
            and [log.index(m) for m in markers] == sorted(log.index(m) for m in markers), "wrong boot")
    return dict(order=[first, second], atomic=True, non_dsi_rejected=True, invalid_preserved=True, mode_preserved=True,
                composed_crc32=frames, resolution=[1440, 3168], virtual_hardware=True,
                powered_down=True, physical_display_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    strict = record("strict-target")
    for path, key in (("Image", "kernel_sha256"), ("normal.initrd", "external_initrd_sha256")):
        require(digest(Path("/strict", path).read_bytes()) == strict[key], "different target")
    def boot(case, label):
        log = Path("/proof", case+".log")
        subprocess.run(COMMAND + ["-kernel", "/strict/Image", "-initrd", "test.initrd",
                       "-serial", "file:" + str(log), "-append", "console=ttyAMA0 ro panic=1 VELOX_RUN="+label],
                       check=True, timeout=90)
        return log.read_text(errors="replace")

    label = secrets.token_hex(16)
    while label[-8:-4] == label[-4:]:
        label = secrets.token_hex(16)
    result = validate(boot("serial", label), label, rebind=True)
    result["cloned_mode_crc_preserved"] = True
    for case, bad in (("short", "1234"), ("identical", "0"*32)):
        text = boot(case, bad)
        require([s for s in text.splitlines() if s.startswith("VXFRAME")] ==
                ["VXFRAME invalid label", "VXFRAME rejected"] and
                "[drm] Initialized vkms" not in text and text.count("reboot: Power down") == 1
                and "Kernel panic" not in text, "unexpected invalid label result")
    result["invalid_labels_rejected"] = True
    Path("/proof/report.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
