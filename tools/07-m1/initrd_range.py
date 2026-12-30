"""Read only the two chosen initrd cells on the pinned crDroid boot."""
import json
import re
import shlex

from device import adb, require, usb_shell
from rehearse import record


def cell(raw):
    value = "".join(raw.split())
    require(re.fullmatch(r"(?:[0-9a-fA-F]{8}){1,2}", value), "missing or invalid initrd cell")
    return int(value, 16)


def compare(start, end, window):
    require(0 < start < end < 1 << 64, "invalid initrd interval")
    expected = int(window["ota"]["ramdisk_start"], 16)
    limit = int(window["window_end_exclusive"], 16)
    return dict(slot="b", initrd_bytes=end-start, start_matches_ota_model=start == expected,
                start_delta_bytes=start-expected, end_margin_bytes=limit-end,
                velox_boot_verified=False)


def check_identity(shell):
    for key, expected in (("ro.product.model", "PJD110"), ("ro.boot.slot_suffix", "_b"),
                          ("ro.build.fingerprint", record("receipt")["build"]),
                          ("sys.boot_completed", "1")):
        require(shell("getprop", key) == expected, "unexpected " + key)


def observe(run=adb):
    shell = usb_shell(run)

    check_identity(shell)
    command = " && ".join("od -An -tx1 /sys/firmware/devicetree/base/chosen/linux,initrd-" + key
                          for key in ("start", "end"))
    rows = shell("su -c " + shlex.quote(command)).splitlines()
    require(len(rows) == 2, "incomplete initrd cells")
    check_identity(shell)
    return compare(cell(rows[0]), cell(rows[1]), record("window"))


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
