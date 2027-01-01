# SPDX-License-Identifier: AGPL-3.0-only
"""Distinguish slot attribute changes from other GPT drift. Offline, no raw output."""
import argparse
import json
from pathlib import Path
import struct
import zlib

from device import require
from gpt_backup import load, replay_unit, UNITS
from installed_firmware import header, inspect, LUNS


def without_checksums(raw):
    return raw[:16] + bytes(4) + raw[20:88] + bytes(4) + raw[92:]


def memory_table(snapshot):
    # A live sample must never pass through the temporary disk replay.
    chunks = snapshot["chunks"].copy()
    sector = snapshot["sector"]
    last = snapshot["last"]
    require(type(sector) is int and sector in (512, 4096) and type(last) is int
            and 4 < last < 2**50//sector and len(chunks) == 4, "invalid memory snapshot")
    require(all(type(lba) is int and 1 <= lba <= last and type(raw) is bytes and
                0 < len(raw) <= 32768 and len(raw) % sector == 0 for lba, raw in chunks.items()),
            "invalid memory extent")

    def read(lba, count):
        raw = chunks.pop(lba, None)
        require(type(raw) is bytes and len(raw) == count*sector, "missing or truncated metadata")
        return raw

    table = inspect(read, sector, snapshot["last"])
    require(not chunks, "unconsumed metadata")
    return table


def compare_unit(unit, old, new):
    left = memory_table(old)
    right = memory_table(new)
    require((old["sector"], old["last"]) == (new["sector"], new["last"]),
            "different unit geometry")
    last = old["last"]
    a, b = old["chunks"], new["chunks"]
    require(a.keys() == b.keys() and left.keys() == right.keys(), "different partition layout")
    for lba in (1, last):
        require(without_checksums(a[lba]) == without_checksums(b[lba]), "different GPT header")
    allowed = {}
    changes = {}
    for name in left:
        delta = left[name][1] ^ right[name][1]
        if delta:
            require(LUNS.get(name) == unit and not delta & ~(255 << 48), "unexpected attribute change")
            pos = (left[name][0]-1)*128 + 54
            allowed[pos] = delta >> 48
            changes[name] = delta >> 48
    for lba in a.keys() - {1, last}:
        diff = {i: x ^ y for i, (x, y) in enumerate(zip(a[lba], b[lba])) if x != y}
        require(diff == allowed, "non-slot GPT change")
    return changes


def exercise(snapshots):
    # Only mutate copies in memory. Both CRCs must be valid to test semantic drift.
    count = 0
    for name, unit in LUNS.items():
        old = snapshots[unit]
        index = replay_unit(**old)[name][0]
        last = old["last"]
        for mask in (4, 8, 64, 128):
            chunks = old["chunks"].copy()
            for lba in (1, last):
                meta, start, _, _ = header(chunks[lba], last, lba == last)
                raw = bytearray(chunks[start])
                raw[(index-1)*128 + 54] ^= mask
                chunks[start] = bytes(raw)
                head = bytearray(without_checksums(chunks[lba]))
                struct.pack_into("<I", head, 88, zlib.crc32(raw[:meta[3]*128]))
                struct.pack_into("<I", head, 16, zlib.crc32(head[:92]))
                chunks[lba] = bytes(head)
            require(compare_unit(unit, old, dict(old, chunks=chunks)) == {name: mask},
                    "slot attribute not detected")
            count += 1
    return dict(simulated_changes_detected=count, device_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--after", type=Path)
    mode.add_argument("--exercise", action="store_true")
    args = parser.parse_args()
    old = load(args.before.absolute())
    if args.exercise:
        result = exercise(old)
    else:
        new = load(args.after.absolute())
        result = {unit: compare_unit(unit, old[unit], new[unit]) for unit in UNITS}
    print(json.dumps(result, sort_keys=True))
