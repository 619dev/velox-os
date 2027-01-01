# SPDX-License-Identifier: AGPL-3.0-only
"""Compare direct crDroid USB device links against the offline module plan."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from rehearse import record
from target.bindings import NODES

KEYS = ("controller", "core", "hs", "ss", "repeater", "switch")

SCRIPT = r"""set -e
inspect() {
    driver=/sys/bus/$2/drivers/$3
    found=0
    for entry in "$driver"/*; do
        [ -L "$entry" ] && [ -L "$entry/of_node" ] || continue
        [ "$(readlink -f "$entry/of_node")" = "/sys/firmware/devicetree/base$4" ] || continue
        dev=$(readlink -f "$entry")
        [ "$(readlink -f "$dev/driver")" = "$driver" ] && [ -r "$dev" ] || exit 1
        found=$((found+1))
        count=0
        for link in "$dev"/supplier:*; do
            [ -L "$link" ] || continue
            [ "$(readlink -f "$link/consumer")" = "$dev" ] || exit 1
            supplier=$(readlink -f "$link/supplier")
            [ -d "$supplier" ] || exit 1
            describe "$1" "$supplier"
            count=$((count+1))
        done
        echo "$1|end|$count"
    done
    [ "$found" = 1 ] || exit 1
}
"""

DRIVER = r"""describe() {
    drv=-
    mod=-
    if [ -L "$supplier/driver" ]; then
        drv=$(readlink -f "$supplier/driver")
        if [ -L "$drv/module" ]; then
            mod=$(readlink -f "$drv/module")
        fi
    fi
    echo "$1|${drv##*/}|${mod##*/}"
}
"""


def script(describe=DRIVER):
    drivers = record("crdroid-bindings")["drivers"]
    return SCRIPT + describe + "".join(shlex.join(["inspect", key, NODES[key][0], drivers[key], NODES[key][2]]) + "\n"
                            for key in KEYS)


def analyze(raw):
    plan = record("phy")
    order = [m.replace("-", "_") for m in plan["early_order"] + plan["controller_modules"]]
    owners = record("crdroid-bindings")["driver_modules"]
    rows = iter(raw.splitlines())
    devices = {}
    for key in KEYS:
        links = []
        for line in rows:
            name, driver, module = line.split("|")
            require(name == key, "unexpected device order")
            if driver == "end":
                require(module == str(len(links)), "incorrect link count")
                break
            require(len(links) < 128 and re.fullmatch(r"[a-zA-Z0-9_,.:-]{1,80}", driver)
                    and re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", module)
                    and (driver != "-" or module == "-"), "invalid supplier")
            if module == "-":
                status = "no-module-link" if driver != "-" else "no-driver-link"
            elif module not in order:
                status = "outside-plan"
            elif not owners[key]:
                status = "consumer-without-module"
            else:
                status = "earlier" if order.index(module) < order.index(owners[key]) else "same-or-later"
            links.append(dict(driver=driver, module=module, order=status))
        else:
            raise ValueError("missing device summary")
        devices[key] = sorted(links, key=lambda item: (item["driver"], item["module"]))
    require(next(rows, None) is None, "trailing device record")
    return dict(system="crDroid", direct_suppliers=devices, native_boot_verified=False)


def capture(run, command):
    shell = usb_shell(run)

    def verify():
        check_identity(shell)
        require(shell("uname", "-r") == record("usb")["kernel"] and
                shell("getprop", "ro.boot.usbcontroller") == "a600000.dwc3", "unexpected platform")

    verify()
    raw = shell("su -c " + shlex.quote(command))
    verify()
    return raw


def observe(run=adb):
    return analyze(capture(run, script()))


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
