# SPDX-License-Identifier: AGPL-3.0-only
"""Opt-in classification of preserved display checkpoints, without exporting logs."""
import argparse
import json
from pathlib import Path
import shlex

from android_console import CONSOLE, REGION
from device import adb, require, usb_shell
from initrd_range import cell, check_identity
from target.panel_trace import classify, GROUPS, STEPS


def probe(label):
    return f"""set -e
grep -q ' /sys/fs/pstore pstore ' /proc/mounts
od -An -tx1 {REGION}/console-size
file={CONSOLE}
[ -x /sys/fs/pstore ] || exit 1
if [ ! -e "$file" ]; then echo missing; exit 0; fi
[ -f "$file" ] && [ ! -L "$file" ] && [ -r "$file" ] || exit 1
wc -c < "$file"
classify_panel() {{
{classify(label)}
}}
classify_panel < "$file"
wc -c < "$file"
"""


def analyze(raw):
    rows = [line.strip() for line in raw.splitlines() if line.strip()]
    require(len(rows) in (2, 4) and cell(rows[0]) == 262144, "unexpected display console")
    result = dict(checkpoint="missing", terminal=False, physical_display_verified=False,
                  boot_verified=False, retention_verified=False)
    if len(rows) == 2:
        require(rows[1] == "missing", "unexpected console state")
        return result
    size, state, end = rows[1:]
    require(size.strip().isdigit() and size == end and 0 < int(size) <= 262144,
            "unstable console length")
    valid = {"absent", "ambiguous"} | {"partial-"+step for step in STEPS}
    valid.update("terminal-"+code for group in GROUPS for code in group.values())
    require(state in valid, "unexpected checkpoint")
    return dict(result, checkpoint=state, terminal=state.startswith("terminal-"))


def observe(folder, replay, run=adb):
    from panel_envelope import verified
    label = verified((folder/"panel.envelope.img").read_bytes(), folder, replay)
    command = probe(label)
    shell = usb_shell(run)
    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "normal crDroid required")
    raw = shell("su -c " + shlex.quote(command))
    check_identity(shell)
    return analyze(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("replay", type=Path)
    parser.add_argument("--live", action="store_true", required=True)
    args = parser.parse_args()
    print(json.dumps(observe(args.build, args.replay), indent=2))
