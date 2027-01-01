"""Opt-in, bounded read-only checks on a previously rooted PJD110.

Raw metadata stays in memory. Only B-slot OTA extents are hashed on the phone.
"""
import argparse
import base64
import json
import re
import shlex
import struct
import zlib

from boot_storage import ROOT
from cold_return import endpoint
from device import adb, require
from firmware_check import TARGETS
from rehearse import record
from slot_handoff import active_changes
from slot_scan import scan

LUNS = {**record("boot-storage")["scsi_luns"], "uefi_b": 4}
HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")


def header(raw, last, backup):
    """Allow only fixed-size entries wholly outside the usable LBA range."""
    sector = len(raw)
    require(sector in (512, 4096) and last > 4, "unexpected sector geometry")
    sig, rev, length, crc, reserved, here, other, lo, hi, guid, start, count, size, checksum = HEADER.unpack_from(raw)
    require(sig == b"EFI PART" and rev == 0x10000 and length == HEADER.size and reserved == 0,
            "invalid GPT header")
    require(zlib.crc32(raw[:16]+bytes(4)+raw[20:length]) == crc, "GPT header CRC failed")
    require((here, other) == ((last, 1) if backup else (1, last)), "invalid GPT locations")
    require(0 < count <= 256 and size == 128 and 2 < lo <= hi < last, "unexpected GPT layout")
    blocks = (count*size+sector-1)//sector
    if backup:
        require(hi < start and start+blocks <= last and last-start <= 32768//sector,
                "unsafe backup array")
    else:
        require(start == 2 and start+blocks <= lo, "unsafe primary array")
    return (lo, hi, guid, count), start, blocks, checksum


def inspect(read, sector, last):
    copies = []
    for backup in (False, True):
        raw = read(last if backup else 1, 1)
        require(len(raw) == sector, "short header")
        meta, start, blocks, crc = header(raw, last, backup)
        if copies:
            require(meta == copies[0][0], "inconsistent GPT headers")
        data = read(start, blocks)
        require(len(data) == blocks*sector, "short array")
        data = data[:meta[3]*128]
        require(zlib.crc32(data) == crc, "GPT array CRC failed")
        copies.append((meta, data))
    require(copies[0] == copies[1], "different GPT copies")
    (lo, hi, _, count), data = copies[0]
    entries = {}
    ranges = []
    for i in range(count):
        offset = i*128
        if not any(data[offset:offset+16]):
            continue
        first, end, flags, label = struct.unpack_from("<QQQ72s", data, offset+32)
        require(lo <= first <= end <= hi, "partition outside usable range")
        ranges.append((first, end))
        name = label.decode("utf-16le").rstrip("\0")
        require(name and name.isascii() and name.isprintable() and name not in entries,
                "unexpected partition name")
        entries[name] = (i+1, flags, (end-first+1)*sector)
    ranges.sort()
    require(all(a[1] < b[0] for a, b in zip(ranges, ranges[1:])), "overlapping entries")
    return entries


def links(shell, names):
    result = {}
    disks = {}
    for name in names:
        path = shell("readlink -f /dev/block/by-name/" + name)
        match = re.fullmatch(r"/dev/block/(sd[a-z]+)([1-9][0-9]*)", path)
        require(match, "invalid device node")
        disk, number = match.groups()
        target = shell("readlink -f /sys/class/block/" + disk + number)
        lun = LUNS[name]
        require(re.fullmatch(re.escape(ROOT) + r"/host([0-9]+)/target\1:0:0/\1:0:0:"
                             + f"{lun}/block/{disk}/{disk}{number}", target), "unexpected LUN")
        require(disks.setdefault(lun, disk) == disk and (disk, int(number)) not in result.values(),
                "inconsistent links")
        result[name] = (disk, int(number))
    require(len(set(disks.values())) == len(disks), "aliased disks")
    return result, disks


def summarize(tables, nodes):
    report, attrs = {}, {}
    for lun, entries in tables.items():
        for name, expected in LUNS.items():
            if expected == lun:
                require(name in entries and entries[name][0] == nodes[name][1], "GPT link mismatch")
        values = {name: item[1] for name, item in entries.items()}
        changed = active_changes(values, "_b", 2)
        report[str(lun)] = dict(populated=len(entries), copies_equal=True, crc_valid=True,
                                modeled_active_changes=len(changed),
                                known_changes=sorted(set(changed).intersection(LUNS)))
        for name, value in values.items():
            if name in LUNS:
                require(name not in attrs and LUNS[name] == lun, "duplicate boot entry")
                attrs[name] = (value >> 48) & 255
    require(set(attrs) == set(LUNS), "incomplete GPT set")
    return dict(units=report, attribute_bytes=attrs, modeled_slot=scan(attrs["boot_a"], attrs["boot_b"]),
                assumes_boot_lun=2, all_luns_verified=False, persistent_write_ruled_out=False)


def read_table(root, disk, *, snapshot=None):
    require(re.fullmatch("sd[a-z]+", disk), "invalid disk")
    path = "/dev/block/" + disk
    sector = int(root("blockdev --getss " + path))
    size = int(root("blockdev --getsize64 " + path))
    require(sector in (512, 4096) and 0 < size < 2**50 and size % sector == 0,
            "unexpected disk size")

    chunks = {}

    def read(lba, count):
        result = root(f"set -o pipefail; dd if={path} bs={sector} skip={lba} count={count} "
                      "2>/dev/null | base64")
        raw = base64.b64decode("".join(result.split()), validate=True)
        if snapshot is not None:
            chunks[lba] = raw
        return raw

    entries = inspect(read, sector, size//sector-1)
    if snapshot is not None:
        snapshot.update(sector=sector, last=size//sector-1, chunks=chunks)
    return entries


def observe(shell, *, gpt=False):
    names = LUNS if gpt else TARGETS
    nodes, disks = links(shell, names)

    def root(command):
        return shell("su -c " + shlex.quote(command))

    require(root("id -u") == "0", "root unavailable")
    sizes = record("firmware-vars")["variables"]
    tables = {}
    if gpt:
        for lun, disk in sorted(disks.items()):
            tables[lun] = read_table(root, disk)

    report = dict(slot="b", ota_extent_match={}, running_firmware_verified=False)
    if gpt:
        report["gpt"] = summarize(tables, nodes)
    for name, (lun, length, expected) in TARGETS.items():
        disk, number = nodes[name]
        part = f"/dev/block/{disk}{number}"
        size = int(root("blockdev --getsize64 " + part))
        require(size == sizes["partition-size:"+name] and size >= length and length % 4096 == 0,
                "capacity mismatch")
        if gpt:
            require(tables[lun][name][2] == size, "GPT size mismatch")
        digest = root(f"set -o pipefail; dd if={part} bs=4096 count={length//4096} "
                      "2>/dev/null | sha256sum")
        require(re.fullmatch(r"[0-9a-f]{64}\s+-", digest), "invalid digest")
        report["ota_extent_match"][name] = digest.split()[0] == expected
    require(links(shell, names) == (nodes, disks), "device links changed")
    return report


def capture(gpt=False):
    before = endpoint()
    token = before.token.split(":")[1]
    report = observe(lambda cmd: adb("-t", token, "shell", cmd).strip(), gpt=gpt)
    require(endpoint() == before, "Android connection changed")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gpt", action="store_true", help="also check GPT copies on units 1, 2 and 4")
    args = parser.parse_args()
    try:
        print(json.dumps(capture(args.gpt), indent=2, sort_keys=True))
    except (ValueError, OSError) as error:
        parser.error(str(error))
