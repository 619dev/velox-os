"""Read selected crDroid memory resources; persist only offsets and lengths."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import cell, check_identity, compare
from rehearse import record

COMMAND = """od -An -tx1 /sys/firmware/devicetree/base/chosen/linux,initrd-start &&
od -An -tx1 /sys/firmware/devicetree/base/chosen/linux,initrd-end &&
(od -An -tx1 -N8 /sys/firmware/fdt 2>/dev/null || echo unavailable) &&
(grep -Ei ' : (Kernel code|Kernel data|FDT|Device Tree|DTB)$' /proc/iomem || test $? = 1)"""


def parse(raw, window):
    rows = raw.splitlines()
    require(len(rows) >= 3, "missing chosen or FDT header")
    start, end = map(cell, rows[:2])
    size = None
    if rows[2] != "unavailable":
        header = cell(rows[2])
        size = header & 0xffffffff
        require(header >> 32 == 0xd00dfeed and size >= 40, "invalid FDT header")
    resources = {}
    for line in rows[3:]:
        m = re.fullmatch(r"\s*([a-f0-9]{1,16})-([a-f0-9]{1,16}) : (Kernel code|Kernel data|FDT|Device Tree|DTB)", line, re.I)
        require(m, "unexpected iomem resource")
        low, high = int(m[1], 16), int(m[2], 16)
        if low == high == 0:
            continue
        key = m[3].lower().replace(" ", "_")
        require(key not in resources and 0 < low <= high, "ambiguous resource")
        resources[key] = dict(offset=low-int(window["kernel_base"], 16), length=high-low+1)
    return dict(chosen=compare(start, end, window), fdt_bytes=size, resources=resources)


def observe(run=adb):
    shell = usb_shell(run)

    check_identity(shell)
    raw = shell("su -c " + shlex.quote(COMMAND))
    check_identity(shell)
    return parse(raw, record("window"))


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
