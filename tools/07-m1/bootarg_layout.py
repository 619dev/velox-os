# SPDX-License-Identifier: AGPL-3.0-only
"""Inspect known argument positions on the running B slot, without exporting boot arguments."""
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity

ANCHORS = dict(vendor="sysctl.kernel.firmware_config.force_sysfs_fallback=1 bootconfig",
               board="loglevel=6 kpti=0 log_buf_len=256K", board_end="slub_debug=-",
               entry="init=/init", console="console=ttynull")


def probe():
    # The DT property ends in NUL. Keep the proc line and DT in the same awk process.
    program = """
NR == 1 { dt=$0 }
{
    text=" " $0 " "
    printf "%d %d", length($0), index($0, dt)
""" + "".join(f'    printf " %d", index(text, " {arg} ")\n' for arg in ANCHORS.values()) + """
    init=0; rd=0; panic=0
    for(i=1;i<=NF;i++) {
        if ($i ~ /^init=/) init++
        if ($i ~ /^rdinit=/) rd++
        if ($i ~ /^panic=/) panic++
    }
    print " " init, rd, panic
}
END { if(NR!=2) exit 1 }
"""
    return r"""set -e
export LC_ALL=C
{ tr '\000' '\n' < /sys/firmware/devicetree/base/chosen/bootargs
cat /proc/cmdline
} | awk """ + shlex.quote(program)


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 2, "incomplete argument layout")
    result = {}
    for key, row in zip(("chosen", "proc"), rows):
        fields = row.split()
        require(len(fields) == 5 + len(ANCHORS) and all(v.isascii() and v.isdigit()
                and len(v) <= 5 for v in fields), "invalid layout")
        size, dt, *values = map(int, fields)
        offsets = dict(zip(ANCHORS, values))
        counts = values[-3:]
        require(0 < size <= 65536 and dt <= size and all(not pos or
                pos + len(ANCHORS[k]) - 1 <= size for k, pos in offsets.items())
                and max(counts) <= size and (not offsets["entry"] or counts[0]), "invalid offsets")
        result[key] = dict(length=size, chosen_at=dt, positions=offsets,
                           counts=dict(zip(("init", "rdinit", "panic"), counts)))
    require(result["chosen"]["chosen_at"] == 1 and (not result["proc"]["chosen_at"] or
            result["proc"]["chosen_at"] + result["chosen"]["length"] - 1 <= result["proc"]["length"]),
            "inconsistent chosen position")
    return dict(result, velox_handoff_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    report = analyze(shell("su -c " + shlex.quote(probe())))
    check_identity(shell)
    return report


if __name__ == "__main__":
    print(json.dumps(observe(), sort_keys=True, indent=2))
