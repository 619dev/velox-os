"""Read only pmsg capacity and presence flags, never the message file."""
import json
import shlex

from boot_path import REGION
from device import adb, require, usb_shell
from initrd_range import cell, check_identity


SCRIPT = f"""set -e
od -An -tx1 {REGION}/pmsg-size
cat /sys/module/ramoops/parameters/pmsg_size
if [ -c /dev/pmsg0 ] && [ -r /sys/class/pmsg/pmsg0/dev ]; then echo yes; else echo no; fi
if grep -q ' /sys/fs/pstore pstore ' /proc/mounts; then echo yes; else echo no; fi
if [ ! -x /sys/fs/pstore ]; then echo unknown
elif [ -f /sys/fs/pstore/pmsg-ramoops-0 ]; then echo present
else echo missing; fi"""


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 5 and rows[1].isascii() and rows[1].isdigit()
            and all(v in ("yes", "no") for v in rows[2:4])
            and rows[4] in ("unknown", "present", "missing"), "unexpected pmsg status")
    tree, kernel = cell(rows[0]), int(rows[1])
    require(0 <= tree <= 1 << 26 and kernel <= 1 << 26, "invalid pmsg capacity")
    return dict(slot="b", tree_bytes=tree, kernel_bytes=kernel, device_present=rows[2] == "yes",
                pstore_mounted=rows[3] == "yes", previous_file=rows[4] if rows[3] == "yes" else "unknown",
                previous_contents_read=False, velox_receipt_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "normal crDroid required")
    raw = shell("su -c " + shlex.quote(SCRIPT))
    check_identity(shell)
    return analyze(raw)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
