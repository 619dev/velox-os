# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only endpoints for one separately authorized restart, no stored samples."""
from device import adb, require
from rehearse import record
from vendor_buffer import PREFIX, UFS_BLOCK
from vendor_drift import read_pair


def sample(endpoint, meta, run=adb):
    def pinned(*args):
        if args == ("devices", "-l"):
            listing = run(*args)
            rows = [r.split() for r in listing.splitlines() if "usb:" in r]
            require(len(rows) == 1 and rows[0][0] == endpoint.serial and endpoint.token in rows[0],
                    "USB identity changed")
            return listing
        require(args[:3] == ("-t", endpoint.token.split(":")[1], "shell"), "transport changed")
        return run(*args)

    first, second = read_pair(meta, pinned)
    require(first == second, "unstable candidate block")
    return first


def compare(before, after, old, new):
    require(before.serial == after.serial and before.port == after.port and
            before.instance != after.instance and before.token != after.token, "not a paired return")
    require(all(type(x) is bytes and len(x) == 4096 for x in (old, new)), "short sample")
    ranges = record("vendor-pmic")["nonzero_storage_selector"]
    require(ranges == [[UFS_BLOCK, 14, 12], [1306, 782, 64], [UFS_BLOCK, 548, 10]],
            "different PMIC model")
    _, start, size = ranges[2]
    changed = {i for i, (a, b) in enumerate(zip(old, new)) if a != b}
    prefix = set(range(len(PREFIX)))
    flag = set(range(start, start+size))
    return dict(prefix_changes=len(changed & prefix), flag_changes=len(changed & flag),
                other_changes=len(changed - prefix - flag), writes_excluded=False)
