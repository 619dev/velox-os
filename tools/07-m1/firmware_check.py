"""Read-only B-slot firmware inventory. Never transfer partition bytes over ADB."""
import argparse
import json
import re

from boot_selection import OTA_EXTENTS
from boot_storage import CONTROLLER, ROOT
from device import adb, require, usb_shell
from rehearse import record

# Lengths are OTA payload extents, not the capacities of the block devices.
TARGETS = {"abl_b": (4, *OTA_EXTENTS["abl"]), "uefi_b": (4, *OTA_EXTENTS["uefi"]),
           "xbl_config_b": (2, *OTA_EXTENTS["xbl_config"])}


def capacity(shell, node):
    raw = shell(f"cat /sys/class/block/{node}/size 2>/dev/null || echo unknown")
    if raw != "unknown":
        require(re.fullmatch("[1-9][0-9]{0,14}", raw), "invalid sector count")
        return int(raw)*512
    row = shell(f"grep -E ' {node}$' /proc/partitions 2>/dev/null || echo unknown")
    if row == "unknown":
        return None
    match = re.fullmatch(r"[0-9]+\s+[0-9]+\s+([1-9][0-9]{0,14})\s+" + node, row)
    require(match, "invalid partition listing")
    return int(match[1])*1024


def observe(run=adb, *, compare=False):
    shell = usb_shell(run)

    def identity():
        require(shell("id", "-u") == "2000", "ordinary shell required")
        for key, value in {"ro.product.model": "PJD110", "ro.boot.slot_suffix": "_b",
                           "ro.build.fingerprint": record("receipt")["build"],
                           "ro.boot.bootdevice": CONTROLLER, "sys.boot_completed": "1"}.items():
            require(shell("getprop", key) == value, "different " + key)

    def links():
        nodes = {}
        for name, (lun, _, _) in TARGETS.items():
            path = shell("readlink", "-f", "/dev/block/by-name/" + name)
            match = re.fullmatch(r"/dev/block/((sd[a-z]+)[1-9][0-9]*)", path)
            require(match, "invalid device link")
            node, disk = match.groups()
            target = shell("readlink", "-f", "/sys/class/block/" + node)
            require(re.fullmatch(re.escape(ROOT) + r"/host([0-9]+)/target\1:0:0/\1:0:0:"
                                 + f"{lun}/block/{disk}/{node}", target), "different controller or LUN")
            require(node not in nodes.values(), "aliased firmware nodes")
            nodes[name] = node
        return nodes

    identity()
    nodes = links()
    results = {}
    for name, node in nodes.items():
        lun, length, expected = TARGETS[name]
        size = capacity(shell, node)
        require(size is None or size >= length, "partition smaller than OTA extent")
        path = "/dev/block/" + node
        access = shell(f"test -r {path} && echo readable || echo unavailable")
        require(access in ("readable", "unavailable"), "unexpected permission result")
        status = "not_requested" if not compare else "unavailable"
        if compare and access == "readable" and size is not None:
            require(length > 0 and length % 4096 == 0, "invalid OTA extent")
            # A failed read must not produce a comparison against a short stream.
            cmd = (f"set -o pipefail; dd if={path} bs=4096 count={length//4096} "
                   "2>/dev/null | sha256sum")
            result = shell(cmd)
            require(re.fullmatch(r"[0-9a-f]{64}\s+-", result), "invalid hash result")
            status = "match" if result.split()[0] == expected else "different"
        results[name] = dict(scsi_lun=lun, capacity_bytes=size, ota_bytes=length,
                             shell_readable=access == "readable", ota_extent=status)
    require(links() == nodes, "firmware links changed")
    identity()
    return dict(slot="b", partitions=results, running_firmware_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", action="store_true", help="hash readable OTA extents on phone")
    args = parser.parse_args()
    try:
        print(json.dumps(observe(compare=args.compare), indent=2, sort_keys=True))
    except ValueError as exc:
        parser.error(str(exc))
