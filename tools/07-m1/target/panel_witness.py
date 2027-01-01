# SPDX-License-Identifier: AGPL-3.0-only
"""Compare a single visual observation with a verified v4 panel request."""
from pathlib import Path
import re
import subprocess

from device import require
from target.outcomes import run_suffix
from target.vkms import GLYPHS


class Witness:
    """A four-digit observation is supporting evidence only, never authentication."""
    def __init__(self, token, command):
        require(run_suffix(token) and command.endswith(f" VELOX_RUN={token} VELOX_PANEL={token}")
                and command.count("VELOX_") == 2, "wrong display request")
        self._expected = token[-4:]

    @classmethod
    def from_generic(cls, folder, *, replay=None):
        # Default init embeds the label. There is no boot command carrying it.
        from target.panel_session import load
        if replay is None:
            token = load(folder)
        else:
            from panel_envelope import verified
            token = verified((folder/"panel.envelope.img").read_bytes(), folder, replay)
        return cls._embedded(token)

    @classmethod
    def from_route(cls, folder, replay, stock):
        from route_envelope import verified
        return cls._embedded(verified((folder/"route.envelope.img").read_bytes(), folder, replay, stock))

    @classmethod
    def _embedded(cls, token):
        require(run_suffix(token), "missing embedded request")
        witness = cls.__new__(cls)
        witness._expected = token[-4:]
        return witness

    def observe(self, code):
        require(self._expected is not None, "observation already recorded")
        expected, self._expected = self._expected, None
        if code is None:
            result = "not_seen"
        elif not isinstance(code, str) or not re.fullmatch("[0-9a-fA-F]{4}", code):
            result = "unreadable"
        else:
            result = "match" if code.lower() == expected else "different"
        return dict(observation=result, native_boot_verified=False, usb_verified=False,
                    recovery_verified=False, flashable=False)


def decode(strip):
    """Read all cells including the two-column gaps, with no prior knowledge of the code."""
    require(len(strip) == 728*196*4, "wrong display strip size")
    background, ink = (value.to_bytes(4, "little") for value in (0x080e1b, 0xf0f6ff))
    glyphs = {tuple(rows): digit for digit, rows in GLYPHS.items()}
    result = ""
    for digit in range(4):
        rows = []
        for y in range(7):
            bits = 0
            for x in range(7 if digit < 3 else 5):
                start = (728*y + 7*digit + x)*28*4
                color = strip[start:start+4]
                require(color == background or (x < 5 and color == ink), "invalid cell color")
                line = color*28
                require(all(strip[p:p+112] == line for p in range(start, start+28*728*4, 728*4)),
                        "inconsistent cell")
                if x < 5:
                    bits = bits*2 + int(color == ink)
            rows.append(bits)
        require(tuple(rows) in glyphs, "unrecognized display glyph")
        result += glyphs[tuple(rows)]
    return result


def rehearse(token, command, *, rebind=False):
    witness = Witness(token, command)
    source = Path(__file__).with_name("handoff_fixture.c")
    flags = ["-DVELOX_REBIND_LAB"] if rebind else []
    subprocess.run(["gcc", *flags, "-O2", "-Wall", "-Wextra", "-Werror", "-DPANEL_PIXELS",
                    "-I/usr/include/libdrm", "-I/project/platform/oneplus12/ram", source,
                    "-o", "panel-fixture"], check=True, timeout=30)
    def render(label):
        raw = subprocess.check_output(["./panel-fixture"], input=label.encode("ascii"), timeout=10)
        return decode(raw)

    for digits in ("0123", "4567", "89ab", "cdef"):
        require(render("0"*28+digits) == digits, "wrong fixture glyphs")
    result = witness.observe(render(token))
    require(result["observation"] == "match", "wrong displayed code")
    return dict(result, synthetic_drm=True, glyphs_checked=16, physical_visibility_verified=False)
