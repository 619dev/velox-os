# SPDX-License-Identifier: AGPL-3.0-only
"""Compare a pinned B-slot phone to both private backups. Only report match flags."""
import argparse
import json
from pathlib import Path
import re

import boot_backup
from device import adb, require, usb_shell, usb_transport
from rehearse import record
from vendor_backup import verified_backup
from vendor_buffer import UFS_BLOCK
from vendor_sample import session


def matches(response, expected, label):
    fields = response.split()
    require(len(fields) == 2 and fields[1] == label and re.fullmatch("[0-9a-f]{64}", fields[0]),
            "unexpected checksum response")
    return fields[0] == expected


def compare(images, block, run=adb):
    initial = boot_backup.read_manifest(images)
    require(boot_backup.rehearse(images) == record("boot-backup"), "different local boot profile")
    manifest = boot_backup.read_manifest(images)["images"]
    require(initial["images"] == manifest, "manifest changed during replay")
    _, meta = verified_backup(block)
    listing = run("devices", "-l")
    token = usb_transport(lambda *_: listing)

    def pinned(*args):
        if args == ("devices", "-l"):
            return listing
        require(args[:3] == ("-t", token, "shell"), "wrong transport")
        return run(*args)

    shell = usb_shell(pinned)
    root, check = session(pinned)
    vendor = check()
    path, _, size, capacity = vendor
    require((size, capacity) == (meta["size"], meta["capacity"]), "vendor geometry changed")
    devices = boot_backup.inventory(shell)
    require(path not in {item[0] for item in devices.values()}, "overlapping device paths")
    results = {}
    for name in boot_backup.PARTS:
        node, length = devices[name]
        require(length == manifest[name]["size"] and
                root("grep -x PARTNAME=" + name + "_b /sys/class/block/" +
                     node.rsplit("/", 1)[1] + "/uevent") == "PARTNAME=" + name + "_b",
                "unexpected partition mapping")
        results[name] = matches(root("sha256sum " + node), manifest[name]["sha256"], node)
    cmd = (f"set -o pipefail; dd if={path} bs={size} skip={UFS_BLOCK} count=1 "
           "2>/dev/null | sha256sum")
    same = matches(root(cmd), meta["sha256"], "-")
    require(check() == vendor and boot_backup.inventory(shell) == devices and
            usb_transport(run) == token, "device changed during comparison")
    return dict(slot="b", boot_matches=results, vendor_block_matches=same,
                historical_rollback_allowed=False, writes_excluded=False, restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("images", type=Path)
    parser.add_argument("block", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.images.absolute(), args.block.absolute()), indent=2, sort_keys=True))
