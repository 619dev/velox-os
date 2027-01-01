# SPDX-License-Identifier: AGPL-3.0-only
"""Classify the PCB value on-device without exporting the raw revision."""
import argparse
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity

COMMAND = r"""
p=/proc/oplusVersion
project=$(cat "$p/prjName" 2>/dev/null) || { echo unavailable; exit 0; }
pcb=$(cat "$p/pcbVersion" 2>/dev/null) || { echo unavailable; exit 0; }
[ "$project" = 22825 ] || { echo wrong_project; exit 0; }
case "$pcb" in
    8|9) echo group1 ;;
    24|16) echo group3 ;;
    40|25|32|33) echo group5 ;;
    ''|*[!0-9]*) echo malformed ;;
    *) echo unlisted ;;
esac
"""


def observe(run=adb, *, allow_su=False):
    shell = usb_shell(run)
    check_identity(shell)
    group = shell(COMMAND)
    elevated = group == "unavailable" and allow_su
    if elevated:
        check_identity(shell)
        group = shell("su -c " + shlex.quote(COMMAND))
    check_identity(shell)
    require(group in ("group1", "group3", "group5", "unlisted"), "PCB group not verified")
    return dict(slot="b", project_matches=True, pcb_group=group, used_su=elevated,
                abl_value_verified=False, physical_a_selection_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-su", action="store_true")
    print(json.dumps(observe(allow_su=parser.parse_args().allow_su), indent=2))
