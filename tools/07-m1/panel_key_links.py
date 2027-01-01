# SPDX-License-Identifier: AGPL-3.0-only
"""Read only binding links and input metadata. Never open an input or SPMI device."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from panel_key import PROBE, analyze
from target.panel_gpio import PROVIDERS

LINKS = r"""
provider() {
    count=0
    for driver in "/sys/module/$1/drivers/"*; do
        [ -L "$driver" ] || continue
        actual=$(readlink -f "$driver") || continue
        [ "$(readlink -f "$actual/module")" = "/sys/module/$1" ] || continue
        for dev in "$actual/"*; do
            [ -L "$dev" ] && [ -L "$dev/of_node" ] || continue
            [ "$(readlink -f "$dev/of_node")" = "/sys/firmware/devicetree/base$2" ] || continue
            [ "$(readlink -f "$dev/driver")" = "$actual" ] || continue
            count=$((count+1))
        done
    done
    echo "$1|$count"
}
"""


def probe():
    return PROBE + LINKS + "".join(shlex.join(["provider", owner, node])+"\n"
                                 for node, _, owner in PROVIDERS)


def result(raw):
    rows = raw.splitlines()
    require(len(rows) == 1+len(PROVIDERS), "unexpected key provider count")
    report = analyze(rows[0])
    matches = {}
    for line, (_, _, owner) in zip(rows[1:], PROVIDERS):
        name, _, count = line.partition("|")
        require(owner == name and re.fullmatch("[0-9]{1,3}", count), "invalid key provider")
        matches[name] = int(count)
    return dict(report, providers=matches, route_matches=report["unique"] and all(n == 1 for n in matches.values()))


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    info = result(shell("su -c "+shlex.quote(probe())))
    check_identity(shell)
    return info


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
