"""Read-only UFS attributes and optional GPT coverage on the pinned phone."""
import argparse
import json
import re
import shlex

from boot_storage import ROOT, read_attribute
from cold_return import endpoint
from device import adb, require
from installed_firmware import read_table
from slot_handoff import active_changes


def collect(root, *, extra_gpt=False, disk_map=None):
    require(root("id -u") == "0", "root unavailable")
    boot_path = ROOT + "/attributes/boot_lun_enabled"
    enabled = read_attribute(root, boot_path, 8)
    disks = {}
    ids = {}
    listing = "for d in /sys/class/block/sd[a-z]; do readlink -f $d; done"
    paths = root(listing)
    for path in paths.splitlines():
        match = re.fullmatch(re.escape(ROOT) + r"/host([0-9]+)/target\1:0:0/\1:0:0:([0-7])/block/(sd[a-z])", path)
        if not match:
            require(not path.startswith(ROOT+"/"), "unrecognized disk")
            continue
        lun, disk = int(match[2]), match[3]
        require(lun not in disks and disk not in disks.values(), "duplicate disk")
        disks[lun] = disk
        ids[str(lun)] = read_attribute(root, path.split("/block/")[0]+"/unit_descriptor/boot_lun_id", 2)
    require({1, 2, 4} <= disks.keys(), "missing expected units")
    report = dict(boot_lun_enabled=enabled, unit_boot_lun_ids=ids, extra_units={},
                  firmware_callback_observed=False)
    if extra_gpt:
        for lun, disk in disks.items():
            if lun in (1, 2, 4):
                continue
            # Skip devices without kernel-recognized partitions.
            ready = root(f"test -f /sys/class/block/{disk}1/partition && echo yes || echo no")
            require(ready == "yes", "no partition evidence for LUN " + str(lun))
            entries = read_table(root, disk)
            flags = {name: row[1] for name, row in entries.items()}
            report["extra_units"][str(lun)] = dict(populated=len(flags), copies_equal=True,
                crc_valid=True, modeled_active_changes=len(active_changes(flags, "_b", 2)))
    require(root(listing) == paths and read_attribute(root, boot_path, 8) == enabled,
            "UFS configuration changed")
    if disk_map is not None:
        disk_map.update(disks)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extra-gpt", action="store_true")
    args = parser.parse_args()
    before = endpoint()
    token = before.token.split(":")[1]
    result = collect(lambda cmd: adb("-t", token, "shell", "su -c "+shlex.quote(cmd)).strip(),
                     extra_gpt=args.extra_gpt)
    require(endpoint() == before, "Android connection changed")
    print(json.dumps(result, sort_keys=True, indent=2))
