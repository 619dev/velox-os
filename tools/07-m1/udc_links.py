"""Compare device and driver links on the phone. Export counts, never link targets."""
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from target.bindings import NODES
from udc_status import UDC

SCRIPT = f"""set -e
u=/sys/class/udc/{UDC}
set -- /sys/class/udc/*
[ "$#" = 1 ] && [ "$1" = "$u" ] || exit 1
check_device() {{
    dev=$(readlink -f "$1")
    driver=/sys/bus/platform/drivers/$2
    [ -d "$dev" ] && [ -d "$driver" ] && [ -r "$driver" ] || exit 1
    [ "$(readlink -f "$dev/driver")" = "$driver" ] || exit 1
    [ "$(readlink -f "$dev/of_node")" = "/sys/firmware/devicetree/base$3" ] || exit 1
    count=0
    for entry in "$driver"/*; do
        [ -L "$entry" ] || continue
        if [ "$(readlink -f "$entry")" = "$dev" ]; then count=$((count+1)); fi
    done
    echo "$count"
}}
core=$(readlink -f "$u/device")
check_device "$core" dwc3 {NODES["core"][2]}
check_device "$core/.." msm-dwc3 {NODES["controller"][2]}
if [ "$(readlink -f /sys/bus/platform/drivers/msm-dwc3/module)" = /sys/module/dwc3_msm ]; then
    echo yes
else
    echo no
fi
[ "$(readlink -f "$u/device")" = "$core" ] || exit 1
"""


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 3 and rows[2] in ("yes", "no") and
            all(x.isascii() and x.isdigit() and len(x) <= 3 for x in rows[:2]), "bad driver record")
    return dict(core_backlinks=int(rows[0]), parent_backlinks=int(rows[1]),
                parent_module_matches=rows[2] == "yes", native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot")
            and shell("getprop", "ro.boot.usbcontroller") == UDC, "unexpected USB platform")
    result = shell("su -c " + shlex.quote(SCRIPT))
    check_identity(shell)
    return analyze(result)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
