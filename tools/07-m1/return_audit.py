# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only B baseline or post-return check. No device commands unless --live is supplied."""
import argparse
import base64
import json
from pathlib import Path

import boot_backup
from backup_compare import matches
from device import adb, require, usb_transport
from gpt_backup import UNITS, load, verified_mapping
from gpt_compare import compare_unit, memory_table
from initrd_range import check_identity
from rehearse import record
from slot_return import baseline
from slot_scan import scan


def classify(a, b, lun, *, exact):
    require(all(type(v) is int and 0 <= v <= 255 for v in (a, b)), "invalid slot flags")
    require(lun == 2 and scan(a, b) == "b" and b & 0x87 == 7, "inconsistent B selection")
    if exact:
        require((a, b) == (0xfb, 0x77), "unexpected baseline")
    else:
        # After an explicit A -> B return the inactive A priority is 2.
        # Unknown states must not be treated as a completed recovery.
        require(a & 0xc7 == 2, "unreviewed inactive A status")
    return dict(gpt_exact=exact, ufs_boot_lun=lun, b_successful=bool(b & 64),
                b_retries=(b >> 3) & 7, a_unbootable=bool(a & 128),
                state="baseline" if exact else "b_successful_with_drift" if b & 64 else "b_not_confirmed")


def metadata(old, new, lun):
    require(set(old) == set(new) == set(UNITS), "incomplete UFS coverage")
    for unit in UNITS:
        changes = compare_unit(unit, old[unit], new[unit])
        require(not changes or unit == 4 and changes.keys() <= {"boot_a", "boot_b"},
                "unexpected partition attribute drift")
    table = memory_table(new[4])
    return classify(*[(table[k][1] >> 48) & 255 for k in ("boot_a", "boot_b")],
                    lun, exact=old == new)


def sample(root, old):
    # mapping checks the controller, unit IDs, boot LUN 2 and by-name links.
    disks, nodes, lun = verified_mapping(root)
    require(lun == 2, "not using B boot unit")
    current = {}
    for unit in UNITS:
        item = old[unit]
        path = "/dev/block/"+disks[unit]
        sector = item["sector"]
        require(root("blockdev --getss "+path) == str(sector) and
                root("blockdev --getsize64 "+path) == str((item["last"]+1)*sector),
                "unexpected disk geometry")
        chunks = {}
        # Read exactly the extents validated in the backup. Never follow live offsets.
        for lba, raw in item["chunks"].items():
            count = len(raw)//sector
            data = root(f"set -o pipefail; dd if={path} bs={sector} skip={lba} count={count} "
                        "2>/dev/null | base64")
            chunks[lba] = base64.b64decode("".join(data.split()), validate=True)
        current[unit] = dict(item, chunks=chunks)
    require(verified_mapping(root) == (disks, nodes, lun), "UFS mapping changed")
    return current, disks, lun


def verify_nodes(shell, disks, table):
    devices = boot_backup.inventory(shell)
    for name, (node, size) in devices.items():
        key = name+"_b"
        index, _, capacity = table[key]
        leaf = disks[4]+str(index)
        require(node == "/dev/block/"+leaf and size == capacity and
                boot_backup.root(shell, f"grep -x PARTNAME={key} /sys/class/block/{leaf}/uevent")
                == "PARTNAME="+key, "different B partition mapping")
    return devices


def observe(old, manifest, run=adb):
    token = usb_transport(run)

    def shell(*args):
        return run("-t", token, "shell", *args).strip()

    def root(command):
        return boot_backup.root(shell, command)

    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "unexpected boot mode")
    first, disks, lun = sample(root, old)
    result = metadata(old, first, lun)
    table = memory_table(first[4])
    devices = verify_nodes(shell, disks, table)
    checks = {}
    for name in boot_backup.PARTS:
        node, size = devices[name]
        require(size == manifest[name]["size"], "different backup size")
        checks[name] = matches(root("sha256sum "+node), manifest[name]["sha256"], node)
    require(verify_nodes(shell, disks, table) == devices and sample(root, old) == (first, disks, lun),
            "unstable partition state")
    check_identity(shell)
    require(usb_transport(run) == token, "USB transport changed")
    return dict(result, stable_gpt_units=len(first), boot_matches=checks,
                b_checks_passed=result["b_successful"] and all(checks.values()),
                physical_restore_verified=False, velox_boot_verified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gpt", type=Path)
    parser.add_argument("images", type=Path)
    parser.add_argument("--live", action="store_true")
    args = parser.parse_args()
    old = load(args.gpt.absolute())
    baseline(old)
    folder = args.images.absolute()
    manifest = boot_backup.read_manifest(folder)
    require(boot_backup.rehearse(folder) == record("boot-backup") and
            manifest == boot_backup.read_manifest(folder), "unverified boot backup")
    if args.live:
        report = observe(old, manifest["images"])
        print(json.dumps(report, indent=2))
        if not report["b_checks_passed"]:
            raise SystemExit(1)
    else:
        require(metadata(old, old, 2)["state"] == "baseline", "unexpected reference state")
        print(json.dumps(dict(backup_verified=True, phone_contacted=False)))


if __name__ == "__main__":
    main()
