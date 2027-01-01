"""Compare UDC function with the active ConfigFS gadget entirely on the phone."""
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from udc_status import UDC

SCRIPT = f"""set -e
u=/sys/class/udc/{UDC}
set -- /sys/class/udc/*
[ "$#" = 1 ] && [ "$1" = "$u" ] || exit 1
cat "$u/state" "$u/current_speed"
owner=$(cat "$u/function")
[ -n "$owner" ] || exit 1
bound=0
match=no
for g in /config/usb_gadget/*; do
    [ -r "$g/UDC" ] || continue
    [ "$(cat "$g/UDC")" = "{UDC}" ] || continue
    bound=$((bound+1))
    if [ "${{g##*/}}" = "$owner" ]; then match=yes; fi
done
[ "$bound" = 1 ] && [ "$owner" = "$(cat "$u/function")" ] || exit 1
echo "$match"
cat "$u/state" "$u/current_speed"
"""


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 5 and rows[:2] == rows[3:] and rows[0] == "configured"
            and rows[1] in ("high-speed", "super-speed") and rows[2] in ("yes", "no"),
            "unexpected controller observation")
    return dict(udc=UDC, state=rows[0], speed=rows[1], busy=True,
                function_matches_binding=rows[2] == "yes", native_boot_verified=False)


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
