# SPDX-License-Identifier: AGPL-3.0-only
"""Run the SDK against a local, anonymous model of the backed-up UFS boot unit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from boot_backup import PARTS, capacity, read_manifest, rehearse
from boot_restore_loopback import CLIENT, exercise
from device import require
from gpt_backup import load, replay_unit
from rehearse import record
from slot_scan import scan

BLOCK = 4096


def geometry(snapshots, manifest):
    tables = {u: replay_unit(**item) for u, item in snapshots.items()}
    item = snapshots[4]
    require(item["sector"] == BLOCK and item["last"] < (8 << 30)//BLOCK, "unexpected boot unit")
    table = tables[4]
    require(scan(*[(table[n][1] >> 48) & 255 for n in ("boot_a", "boot_b")]) == "b",
            "unexpected active slot")
    spans = {}
    for name in PARTS:
        for suffix in ("_a", "_b"):
            key = name + suffix
            require([u for u, entries in tables.items() if key in entries] == [4], "ambiguous boot target")
            capacity(name, table[key][2])
        index, _, size = table[name + "_b"]
        require(manifest["images"][name]["size"] == size, "backup does not fit GPT")
        advertised = record("fastboot").get("partition-size:" + name + "_b")
        require(advertised is None or int(advertised, 16) == size, "different Fastboot capacity")
        # replay_unit has checked both arrays, CRCs, 128-byte stride, and inclusive bounds.
        first, last = struct.unpack_from("<QQ", item["chunks"][2], (index-1)*128+32)
        require((last-first+1)*BLOCK == size, "unexpected partition extent")
        spans[name] = first*BLOCK, size
    return spans


def read_at(disk, start, size):
    disk.seek(start)
    raw = disk.read(size)
    require(len(raw) == size, "short model read")
    return raw


def checksum(disk, start, size):
    h = hashlib.sha256()
    while size:
        chunk = read_at(disk, start, min(size, 1 << 20))
        h.update(chunk)
        start += len(chunk)
        size -= len(chunk)
    return h.hexdigest()


def receive(disk, span, expected, payload, *, interrupt):
    start, size = span
    require(len(payload) == size and size >= 2*BLOCK and start % BLOCK == size % BLOCK == 0,
            "invalid virtual write")
    require(hashlib.sha256(payload).hexdigest() == expected, "wrong image")
    guards = (start-BLOCK, start+size)
    edges = [read_at(disk, pos, BLOCK) for pos in guards]
    length = size - BLOCK if interrupt else size
    disk.seek(start)
    require(disk.write(memoryview(payload)[:length]) == length, "short model write")
    disk.flush()
    os.fsync(disk.fileno())
    require(edges == [read_at(disk, pos, BLOCK) for pos in guards], "neighbor changed")
    require(checksum(disk, start, length) == hashlib.sha256(memoryview(payload)[:length]).hexdigest(),
            "incorrect prefix")
    matched = checksum(disk, start, size) == expected
    require(matched != interrupt, "unexpected full readback")
    return matched


def run(folder, gpt):
    require(folder.resolve() == folder, "unexpected backup path")
    version = subprocess.check_output([CLIENT, "--version"], timeout=5, text=True).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unexpected SDK")
    manifest = read_manifest(folder)
    require(rehearse(folder) == record("boot-backup") and manifest == read_manifest(folder),
            "unexpected backup")
    snapshots = load(gpt)
    spans = geometry(snapshots, manifest)
    unit = snapshots[4]
    with tempfile.TemporaryFile() as disk:
        disk.truncate((unit["last"]+1)*BLOCK)
        for lba, data in unit["chunks"].items():
            disk.seek(lba*BLOCK)
            require(disk.write(data) == len(data), "short metadata write")
        for name, (start, size) in spans.items():
            # Make even a zero-padded last block detectably different.
            with (folder/(name+".img")).open("rb") as source:
                tail = read_at(source, size-BLOCK, BLOCK)
            disk.seek(start+size-BLOCK)
            require(disk.write(bytes(b ^ 255 for b in tail)) == BLOCK, "failed fault setup")
        for name, span in spans.items():
            entry = manifest["images"][name]
            for interrupt in (True, False):
                calls = []

                def receiver(target, payload):
                    require(not calls and target == name, "unexpected target or retry")
                    calls.append(target)
                    return receive(disk, span, entry["sha256"], payload, interrupt=interrupt)

                exercise(folder, name, entry, receiver=receiver, expect_failure=interrupt)
                require(calls == [name], "missing modeled write")
        for name, span in spans.items():
            require(checksum(disk, *span) == manifest["images"][name]["sha256"], "final image changed")
        for lba, data in unit["chunks"].items():
            require(read_at(disk, lba*BLOCK, len(data)) == data, "GPT changed")
    return dict(targets=len(spans), interrupted_writes_detected=len(spans), sdk_failures=len(spans),
                final_readbacks=len(spans), sector_bytes=BLOCK, adjacent_sectors_unchanged=True,
                modeled_gpt_unchanged=True, phone_contacted=False, device_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("gpt", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.backup.absolute(), args.gpt.absolute()), indent=2, sort_keys=True))
