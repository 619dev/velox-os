# SPDX-License-Identifier: AGPL-3.0-only
"""Read USB roles on the current crDroid cable connection. No role writes."""
import json

from device import adb, require
from target.bindings import NODES
from udc_status import UDC
from usb_suppliers import capture

SCRIPT = f"""set -e
u=/sys/class/udc/{UDC}
core=$(readlink -f "$u/device")
parent=$(readlink -f "$core/..")
[ "$(readlink -f "$core/of_node")" = /sys/firmware/devicetree/base{NODES["core"][2]} ]
[ "$(readlink -f "$parent/of_node")" = /sys/firmware/devicetree/base{NODES["controller"][2]} ]
[ "$(readlink -f "$core/driver")" = /sys/bus/platform/drivers/dwc3 ]
[ "$(readlink -f "$parent/driver")" = /sys/bus/platform/drivers/msm-dwc3 ]
ucsi=/sys/firmware/devicetree/base{NODES["ucsi"][2]}
""" + r"""
snapshot() {
    cat "$u/state"
    tr -d '\000' < "$core/of_node/dr_mode"
    echo
    for r in /sys/class/usb_role/*; do
        [ -d "$r" ] || continue
        target=$(readlink -f "$r/device" || true)
        case "$target" in
            "$core") owner=core ;;
            "$parent") owner=parent ;;
            *) owner=unknown ;;
        esac
        role=absent
        if [ -e "$r/role" ]; then role=unreadable; fi
        if [ -r "$r/role" ]; then role=$(cat "$r/role"); fi
        [ "$(readlink -f "$r/subsystem")" = /sys/class/usb_role ]
        echo "switch|$owner|$role"
    done
    for p in /sys/class/typec/port*; do
        [ -r "$p/data_role" ] && [ -r "$p/power_role" ] || continue
        [ "$(readlink -f "$p/subsystem")" = /sys/class/typec ]
        origin=other
        if [ "$(readlink -f "$p/device/of_node" || true)" = "$ucsi" ]; then
            origin=ucsi
        fi
        data=$(cat "$p/data_role")
        power=$(cat "$p/power_role")
        echo "port|$origin|$data|$power"
    done
    echo end
}
snapshot
snapshot
"""


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 12 and rows[:6] == rows[6:], "unstable or incomplete USB roles")
    state, mode, first, second, port, end = rows[:6]
    require(state == "configured" and mode == "otg" and end == "end", "unexpected controller")
    require({first, second} == {"switch|core|absent", "switch|parent|device"},
            "unexpected USB switch ownership or role")
    require(port == "port|ucsi|host [device]|source [sink]", "unexpected Type-C port or roles")
    return dict(system="crDroid", dr_mode=mode, state=state, core_role_attribute=False,
                parent_role="device", typec_owner="ucsi", data_role="device", power_role="sink",
                native_boot_verified=False, velox_usb_verified=False)


def observe(run=adb):
    return analyze(capture(run, SCRIPT))


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
