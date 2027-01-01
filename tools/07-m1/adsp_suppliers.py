# SPDX-License-Identifier: AGPL-3.0-only
"""Count ADSP provider backlinks and regulator owners without reading values."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from target.adsp_preflight import LINKS, RAILS

SCRIPT = r"""set -e
match() {
    node=/sys/firmware/devicetree/base$2
    driver=/sys/bus/platform/drivers/$3
    module=/sys/module/$4
    count=0
    if [ -r "$driver" ] && [ "$(readlink -f "$driver/module")" = "$module" ]; then
        for d in "$driver"/*; do
            [ -L "$d" ] && [ -L "$d/of_node" ] || continue
            [ "$(readlink -f "$d/of_node")" = "$node" ] || continue
            [ "$(readlink -f "$d/driver")" = "$driver" ] || continue
            count=$((count+1))
        done
    fi
    echo "$1|$count"
    [ "$#" = 5 ] || return 0
    count=0
    for r in /sys/class/regulator/regulator.*; do
        [ -L "$r/of_node" ] || continue
        [ "$(readlink -f "$r/of_node")" = "/sys/firmware/devicetree/base$5" ] || continue
        [ "$(readlink -f "$r/subsystem")" = /sys/class/regulator ] || continue
        [ "$(readlink -f "$r/device/of_node")" = "$node" ] || continue
        [ "$(readlink -f "$r/device/driver")" = "$driver" ] || continue
        [ "$(readlink -f "$r/device/driver/module")" = "$module" ] || continue
        count=$((count+1))
    done
    echo "$1_rail|$count"
}
"""


def probe():
    return SCRIPT + "".join(shlex.join(["match", key, *fields] + ([RAILS[key]] if key in RAILS else []))
                            +"\n" for key, fields in LINKS.items())


def analyze(raw):
    counts = {}
    expected = [k for key in LINKS for k in ([key, key+"_rail"] if key in RAILS else [key])]
    rows = raw.splitlines()
    require(len(rows) == len(expected), "incomplete ADSP suppliers")
    for key, row in zip(expected, rows):
        name, _, value = row.partition("|")
        require(key == name and re.fullmatch("[0-9]{1,3}", value), "unexpected ADSP supplier")
        counts[key] = int(value)
    return dict(system="crDroid", bindings={k: counts[k] for k in LINKS},
                rails={k: counts[k+"_rail"] for k in RAILS},
                all_unique=all(n == 1 for n in counts.values()),
                native_boot_verified=False, velox_usb_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    info = analyze(shell("su -c "+shlex.quote(probe())))
    check_identity(shell)
    return info


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
