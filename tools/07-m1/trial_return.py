# SPDX-License-Identifier: AGPL-3.0-only
"""Optional fixed-category Android boot reason checks, no log export."""
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity

REASONS = {"bootloader", "reboot", "reboot,adb", "reboot,bootloader", "reboot,normal",
           "reboot,userrequested", "shutdown,userrequested", "power_key", "power_on",
           "kernel_panic", "watchdog", "cold", "warm", "hard", "unknown", "normal", "reboot,"}
MODES = {"normal", "reboot", "unknown"}
KEYS = ("previous_panic", "previous_watchdog", "reason_line")
SCRIPT = """set -o pipefail
dmesg | awk '
BEGIN { panic=0; wdog=0; reason=0 }
{
 line=tolower($0)
 if (line ~ /(last |previous |bootreason|boot reason|reset reason|reboot reason|pon reason|poff reason)/) {
   if (line ~ /(bootreason|boot reason|reset reason|reboot reason|pon reason|poff reason)/) reason++
   if (line ~ /kernel[_ -]panic/) panic++
   if (line ~ /watchdog|wdog/) wdog++
 }
}
END {print panic, wdog, reason}'"""


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    props = {}
    for key in ("ro.bootmode", "ro.boot.mode", "ro.boot.bootreason", "sys.boot.reason"):
        raw = shell("getprop", key)
        allowed = MODES if key in ("ro.bootmode", "ro.boot.mode") else REASONS
        props[key] = raw if raw in allowed else "other" if raw else "missing"
    flags = shell("su -c " + shlex.quote(SCRIPT)).split()
    require(len(flags) == len(KEYS) and all(x.isascii() and x.isdigit() and len(x) <= 7 for x in flags),
            "bad counter response")
    check_identity(shell)
    return dict(properties=props, mentions=dict(zip(KEYS, map(int, flags))), pid1_verified=False)


if __name__ == "__main__":
    print(json.dumps(observe(), sort_keys=True))
