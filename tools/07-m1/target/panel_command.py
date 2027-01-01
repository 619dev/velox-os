# SPDX-License-Identifier: AGPL-3.0-only
"""Replay the measured bootargs envelope without copying private boot arguments."""
import re

from device import require
from target.strict_capture import board_line, command_budget


def layout(board, vendor, tagged, selectors, observed, config):
    require(re.fullmatch(re.escape(vendor) + r" VELOX_RUN=([0-9a-f]{32}) VELOX_PANEL=\1", tagged),
            "ambiguous panel request")
    line = board_line(board, vendor, tagged, observed)
    prefix = board + " " + tagged
    start = len(prefix) + 1
    entry = line.index("init=/init ro")
    require(start+len(selectors) < entry and selectors.isascii() and selectors.isprintable()
            and re.fullmatch(r"msm_drm[.]dsi_display0=[a-zA-Z0-9_,:-]+"
                             r"( msm_drm[.]dsi_display1=[a-zA-Z0-9_,:-]+)?", selectors),
            "invalid DSI placeholder")
    # Only the outer anchors were measured. Model DSI options inside the gap
    # and preserve all whitespace beyond their synthetic position.
    args = line[:start] + selectors + line[start+len(selectors):]
    budget = command_budget(config, args)
    return args, dict(budget, board_bytes=len(board), selector_bytes=len(selectors),
                      selector_positions_verified=False)


def verify(text, full, label, expected):
    # Linux print_kernel_cmdline collapses spaces at wrap boundaries.
    prefix = "Kernel command line: "
    lines = [s.partition(prefix)[2] for s in text.splitlines() if prefix in s]
    require(len(lines) >= 2 and all(s.endswith(" \\") for s in lines[:-1])
            and not lines[-1].endswith(" \\"), "incomplete wrapped command")
    merged = " ".join([s[:-2] for s in lines[:-1]] + [lines[-1]])
    require(merged.split() == full.split() and
            [s for s in merged.split() if s.startswith("VELOX_")] ==
            ["VELOX_RUN="+label, "VELOX_PANEL="+label], "unexpected panel command")
    marker = f"VELOX07 waffle pid1 {expected} run={label}"
    messages = [s[s.index("VELOX07 "):] for s in text.splitlines() if "VELOX07 " in s]
    require(messages == [marker] and text.count("reboot: Power down") == 1 and
            text.rindex(prefix) < text.index(marker) < text.index("reboot: Power down")
            and not any(x in text for x in ("Kernel panic", "BUG:", "Oops:", "WARNING:",
                                            "Decoding failed", "panel committed", "VXFRAME")),
            "missing or ambiguous panel result")
    project = expected == "reject panel suppliers"
    require(expected in ("reject panel selection", "reject panel suppliers") and
            text.count("KE Project:") == text.count("get_project:") == int(project),
            "unexpected project check")
    if project:
        require(text.rindex(prefix) < text.index("KE Project:22825,") <
                text.index("get_project:22825,") < text.index(marker), "different display project")
    return dict(outcome=expected, serial=False, command_lines=len(lines),
                project_observed=project, display_committed=False)
