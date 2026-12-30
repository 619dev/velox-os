"""Observe the current crDroid USB peripheral. No endpoint or ConfigFS writes."""
import json
import shlex

from device import adb, require, usb_shell
from early_args import EXPECTED
from initrd_range import check_identity
from target.bindings import NODES

UDC = EXPECTED["usbcontroller"]
SCRIPT = f"""set -e
base=/sys/class/udc
[ -r "$base" ] && [ -x "$base" ] || exit 1
count=0
for p in "$base"/*; do
    if [ -d "$p" ]; then count=$((count+1)); fi
done
echo "$count"
u="$base/{UDC}"
[ -d "$u" ] || exit 1
cat "$u/state" "$u/current_speed" "$u/maximum_speed"
match_link() {{
    if [ "$(readlink -f "$1")" = "$2" ]; then echo yes; else echo no; fi
}}
match_link "$u/device/of_node" /sys/firmware/devicetree/base{NODES["core"][2]}
match_link "$u/device/driver" /sys/bus/platform/drivers/dwc3
match_link "$u/device/../driver" /sys/bus/platform/drivers/msm-dwc3
match_link "$u/device/../of_node" /sys/firmware/devicetree/base{NODES["controller"][2]}
bind=0
acm=0
for g in /config/usb_gadget/*; do
    [ -r "$g/UDC" ] || continue
    [ "$(cat "$g/UDC")" = "{UDC}" ] || continue
    bind=$((bind+1))
    for item in "$g"/configs/*/*; do
        [ -L "$item" ] || continue
        case "$(readlink -f "$item")" in */functions/acm.*) acm=$((acm+1)) ;; esac
    done
done
echo "$bind"
echo "$acm"
if [ -e /sys/class/tty/ttyGS0/dev ]; then echo yes; else echo no; fi
cat "$u/state" "$u/current_speed"
"""


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 13 and all(v.isascii() and v.isdigit() and len(v) <= 3
                                   for v in (rows[0], rows[8], rows[9])), "invalid UDC counters")
    speeds = ("low-speed", "full-speed", "high-speed", "super-speed", "super-speed-plus")
    require(rows[1] == "configured" and rows[1:3] == rows[11:] and rows[2] in speeds
            and rows[3] in speeds and speeds.index(rows[2]) <= speeds.index(rows[3]),
            "unstable USB state or unknown speed")
    require(all(v in ("yes", "no") for v in rows[4:8]+[rows[10]]), "invalid UDC link status")
    return dict(slot="b", udc=UDC, udc_count=int(rows[0]), state=rows[1], speed=rows[2],
                maximum_speed=rows[3], core_dt=rows[4] == "yes", core_driver=rows[5] == "yes",
                parent_driver=rows[6] == "yes", parent_dt=rows[7] == "yes",
                bound_gadgets=int(rows[8]), acm_links=int(rows[9]), ttyGS0_present=rows[10] == "yes",
                native_boot_verified=False, velox_usb_verified=False)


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
