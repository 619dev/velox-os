# SPDX-License-Identifier: AGPL-3.0-only
"""Compare the boot driver's exact matches on crDroid, returning counts only."""
import json
import shlex

from device import adb, require
from rehearse import record
from target.bindings import NODES, PIN_NODES
from target.stages import CHECKS, extra_nodes
from usb_suppliers import capture

SCRIPT = r"""set -e
inspect() {
    driver=/sys/bus/$2/drivers/$3
    count=0
    [ -d "$driver" ] && [ -r "$driver" ] || exit 1
    for entry in "$driver"/*; do
        [ -L "$entry" ] && [ -L "$entry/of_node" ] || continue
        [ "$(readlink -f "$entry/of_node")" = "/sys/firmware/devicetree/base$4" ] || continue
        [ "$(readlink -f "$entry/driver")" = "$driver" ] || continue
        if [ "$5" = - ]; then
            [ ! -L "$driver/module" ] || continue
        else
            [ "$(readlink -f "$driver/module")" = "/sys/module/$5" ] || continue
        fi
        count=$((count+1))
    done
    echo "$1|$count"
}
"""


def targets():
    bindings, pins = record("crdroid-bindings"), record("crdroid-pins")
    nodes = {**NODES, **PIN_NODES}
    result = {}
    for key in CHECKS + ("switch", "controller", "core"):
        source = pins if key in PIN_NODES else bindings
        result[key] = (nodes[key][0], source["drivers"][key], nodes[key][2],
                       source["driver_modules"][key] or "-")
    result.update(extra_nodes(record("controller-trees")))
    return result


def analyze(raw, expected):
    rows = raw.splitlines()
    require(len(rows) == len(expected) == 18, "incomplete binding check")
    counts = {}
    for row, key in zip(rows, expected):
        name, value = row.split("|")
        require(name == key and value.isascii() and value.isdigit() and len(value) <= 3,
                "invalid driver count")
        counts[key] = int(value)
    return dict(system="crDroid", matches=counts, native_boot_verified=False)


def observe(run=adb):
    expected = targets()
    script = SCRIPT + "".join(shlex.join(["inspect", key, *fields]) + "\n"
                              for key, fields in expected.items())
    return analyze(capture(run, script), expected)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
