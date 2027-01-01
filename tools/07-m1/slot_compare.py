# SPDX-License-Identifier: AGPL-3.0-only
"""Compare fixed whole-partition pairs without exporting bytes or retaining hashes."""
import argparse
import json
from pathlib import Path
import re

import boot_backup
import gpt_backup
from boot_storage import ROOT
from device import require
from initrd_range import check_identity

PARTS = ("abl", "xbl", "xbl_config", "uefi", *boot_backup.PARTS)


def layout(tables):
    result = {}
    for part in PARTS:
        for slot in "ab":
            key = part+"_"+slot
            unit = ("ab".index(slot)+1) if part in ("xbl", "xbl_config") else 4
            require([u for u in tables if key in tables[u]] == [unit], "wrong logical unit: "+key)
            number, _, size = tables[unit][key]
            require(0 < number <= 256 and 0 < size <= 201326592 and size % 4096 == 0, "bad geometry")
            if part in boot_backup.PARTS:
                boot_backup.capacity(part, size)
            result[key] = unit, number, size
        require(result[part+"_a"][2] == result[part+"_b"][2], "different capacities")
    return result


def inventory(shell, expected):
    check_identity(shell)
    disks, nodes = {}, {}
    for name, (unit, number, size) in expected.items():
        node = shell("readlink", "-f", "/dev/block/by-name/"+name)
        match = re.fullmatch(r"/dev/block/(sd[a-z])([1-9][0-9]*)", node)
        require(match and int(match[2]) == number, "unexpected device: "+name)
        disk, leaf = match[1], node.split("/")[-1]
        base = "/sys/class/block/"+leaf
        require(re.fullmatch(re.escape(ROOT)+r"/host([0-9]+)/target\1:0:0/\1:0:0:"
                             +f"{unit}/block/{disk}/{leaf}", shell("readlink", "-f", base)),
                "wrong controller: "+name)
        require(disks.setdefault(unit, disk) == disk and node not in nodes.values(), "aliased mapping")
        require(boot_backup.root(shell, f"grep -x PARTNAME={name} {base}/uevent && blockdev --getsize64 {node}")
                .splitlines() == ["PARTNAME="+name, str(size)], "wrong name or capacity: "+name)
        nodes[name] = node
    require(len(set(disks.values())) == len(disks), "aliased unit")
    check_identity(shell)
    return nodes


def compare(shell, expected, manifest):
    nodes = inventory(shell, expected)
    hashes = {}
    for key, node in nodes.items():
        fields = boot_backup.root(shell, "sha256sum "+node).split()
        require(len(fields) == 2 and fields[1] == node and re.fullmatch("[a-f0-9]{64}", fields[0]),
                "invalid checksum: "+key)
        hashes[key] = fields[0]
    require(inventory(shell, expected) == nodes, "mapping changed")
    return dict(active_slot="b", matched_nodes=len(nodes),
                equal={k: hashes[k+"_a"] == hashes[k+"_b"] for k in PARTS},
                b_backup_matches={k: hashes[k+"_b"] == manifest[k]["sha256"] for k in boot_backup.PARTS},
                slot_a_boot_verified=False, restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--read-pairs", action="store_true", required=True)
    parser.add_argument("gpt", type=Path)
    parser.add_argument("images", type=Path)
    args = parser.parse_args()
    expected = layout({u: gpt_backup.replay_unit(**s) for u, s in gpt_backup.load(args.gpt.resolve()).items()})
    manifest = boot_backup.read_manifest(args.images.resolve())["images"]
    shell, _ = boot_backup.connect()
    print(json.dumps(compare(shell, expected, manifest), indent=2))
