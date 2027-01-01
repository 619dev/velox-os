# SPDX-License-Identifier: AGPL-3.0-only
"""Compare two read-only Bootloader samples to the private backup geometry."""
import re

from device import require
from entry import run
from fastboot_rejoin import identify, query
from usb_watch import registry

KEYS = ("partition-size:oplusreserve1", "logical-block-size")


def parse(key, response):
    require(key in KEYS, "unexpected variable")
    text = response.stdout + "\n" + response.stderr
    values = re.findall("^" + re.escape(key) + r":[ \t]*([^\r\n]*)", text, re.M)
    if response.returncode:
        require(not values and "variable not found" in text.lower(), "failed geometry query")
        return None
    require(len(values) == 1, "missing or duplicate geometry")
    value = values[0].strip()
    require(re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20}", value), "invalid size")
    size = int(value, 16 if value.lower().startswith("0x") else 10)
    require(0 < size < 2**64 and size % 512 == 0, "invalid geometry")
    return size


def observe(identity, meta, command=run, scan=registry):
    def sample():
        query(command, scan, identity)
        values = []
        for key in KEYS:
            require(identify(command, scan) == identity, "USB changed")
            values.append(parse(key, command("-s", identity[0], "getvar", key)))
        return values

    first = sample()
    require(first == sample(), "geometry changed")
    query(command, scan, identity)
    capacity, block = first
    return dict(slot="b", rounds=2, capacity_visible=capacity is not None,
                capacity_matches_backup=None if capacity is None else capacity == meta["capacity"],
                logical_block_matches_backup=None if block is None else block == meta["size"],
                write_verified=False, restore_verified=False)
