# SPDX-License-Identifier: AGPL-3.0-only
"""Compare the Type-C class alias with the port's direct child on-device."""
import json
import shlex

from device import adb, require
from target.bindings import NODES
from usb_suppliers import capture

SCRIPT = "ucsi=" + shlex.quote("/sys/firmware/devicetree/base" + NODES["ucsi"][2]) + r"""
set -e
root=/sys/class/typec
[ -r "$root" ] && [ -x "$root" ]
sample() {
    count=0
    owner=0
    child=0
    alias=0
    subsystem=0
    current=absent
    for port in "$root"/port*; do
        case "${port##*/port}" in ''|*[!0-9]*) continue ;; esac
        [ -d "$port" ] || exit 1
        count=$((count+1))
        if [ "$(readlink -f "$port/device/of_node")" = "$ucsi" ] &&
           [ "$(readlink -f "$port/subsystem")" = "$root" ]; then owner=1; fi
        peer="$port/${port##*/}-partner"
        if [ -d "$peer" ] && [ ! -L "$peer" ]; then
            child=1
            current=$(stat -Lc '%d:%i' "$peer")
            if [ -d "$port-partner" ] && [ "$(stat -Lc '%d:%i' "$port-partner")" = "$current" ]; then alias=1; fi
            if [ "$(readlink -f "$peer/subsystem")" = "$root" ]; then subsystem=1; fi
        fi
    done
    echo "$count $owner $child $alias $subsystem"
}
sample
first=$current
sleep 1
sample
if [ "$first" = "$current" ] && [ "$first" != absent ]; then echo 1; else echo 0; fi
"""


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 3 and rows[0] == rows[1] and rows[2] in ("0", "1"),
            "unstable or incomplete partner sample")
    fields = rows[0].split()
    require(len(fields) == 5 and fields[0] == "1" and all(v in ("0", "1") for v in fields),
            "unexpected Type-C port count or checks")
    require(fields[2] == "1" or fields[3:] + [rows[2]] == ["0"] * 3, "missing partner child")
    return dict(ports=1, ucsi_owner=fields[1] == "1", direct_child=fields[2] == "1",
                class_alias_matches=fields[3] == "1", subsystem_matches=fields[4] == "1",
                same_partner=rows[2] == "1", velox_usb_verified=False)


def observe(run=adb):
    return analyze(capture(run, SCRIPT))


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
