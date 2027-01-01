# SPDX-License-Identifier: AGPL-3.0-only
"""Check split ADSP firmware in the pinned OTA, without mounting or exporting it."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zipfile

from device import require
from ota_policy import read_chunks
from rehearse import record

SECTOR = 4096
CLUSTER = 4 * SECTOR


def prefix(ota):
    with ota.open("rb") as source:
        require(hashlib.file_digest(source, "sha256").hexdigest() == record("receipt")["zip_sha256"],
                "unexpected OTA")
        source.seek(0)
        with zipfile.ZipFile(source) as archive, archive.open("payload.bin") as stream:
            magic, version, size, sig = struct.unpack(">4sQQI", stream.read(24))
            require(magic == b"CrAU" and version == 2 and 0 < size <= 64 << 20, "payload header")
            wanted = range(0, 100 << 20, 2 << 20)
            chunks = read_chunks(stream, stream.read(size), 24+size+sig, b"modem", set(wanted))
            return b"".join(chunks[i] for i in wanted)


def entry(pair):
    # Each pinned name uses just one VFAT long-name record.
    long, short = pair[:32], pair[32:]
    require(len(pair) == 64 and long[0] == 0x41 and long[11:13] == b"\x0f\x00" and
            long[26:28] == short[20:22] == b"\0\0", "wrong FAT entry")
    check = 0
    for byte in short[:11]:
        check = (((check >> 1) | ((check & 1) << 7)) + byte) & 255
    require(check == long[13], "FAT name checksum")
    name = (long[1:11]+long[14:26]+long[28:32]).decode("utf-16le").split("\0")[0]
    return name, short[11], *struct.unpack_from("<HI", short, 26)


def files(data):
    require(data[11:24] == bytes.fromhex("00100401000200020000f80b00") and
            data[54:62] == b"FAT16   " and data[SECTOR:12*SECTOR] == data[12*SECTOR:23*SECTOR],
            "changed FAT layout")
    require(entry(data[23*SECTOR:23*SECTOR+64]) == ("image", 16, 2, 0), "wrong image directory")
    folder = data[27*SECTOR:27*SECTOR+CLUSTER]
    result = {}
    cursor = 3632
    # This exact release has contiguous, ordered chains in the first directory cluster.
    for pos in range(10112, 13952, 64):
        name, attr, first, size = entry(folder[pos:pos+64])
        require(name not in result and attr == 32 and first == cursor and size > 0, "changed ADSP file")
        cursor += (size+CLUSTER-1)//CLUSTER
        start = 27*SECTOR+(first-2)*CLUSTER
        require(cursor <= 6313 and start+size <= len(data), "outside verified prefix")
        for index in range(first, cursor):
            link, = struct.unpack_from("<H", data, SECTOR+index*2)
            require(link == (65535 if index+1 == cursor else index+1), "broken ADSP chain")
        result[name] = data[start:start+size]
    require(cursor == 6313, "incomplete ADSP extent")
    return result


def verify(group, region, count, machine):
    base, capacity = region
    header = group.get("b00", b"")
    require(len(header) == 52+32*count and header[:7] == b"\x7fELF\x01\x01\x01" and
            struct.unpack_from("<HHIII", header, 16) == (2, machine, 1, base, 52) and
            struct.unpack_from("<HHH", header, 40) == (52, 32, count), "wrong split ELF")
    rows = list(struct.iter_unpack("<8I", header[52:]))
    tail = f"b{count-1:02}"
    require(rows[0][0] == rows[-1][0] == 0 and rows[0][4] == len(header) and
            rows[-1][6] == 0x2000000 and len(group.get(tail, b"")) == rows[-1][4] > 0 and
            group.get("mdt") == header+group[tail], "inconsistent MDT")
    expected = {"mdt", "b00", tail}
    total = span = 0
    for i, (kind, _, _, addr, size, memory, _, _) in enumerate(rows[1:-1], 1):
        require(kind == 1 and 0 < memory and size <= memory and
                base <= addr and addr+memory <= base+capacity, "invalid load range")
        span = max(span, addr+memory-base)
        if size:
            name = f"b{i:02}"
            require(len(group.get(name, b"")) == size, "missing or short ADSP segment")
            expected.add(name)
            total += size
    require(set(group) == expected, "unexpected segment")
    return dict(load_segments=count-2, file_segments=len(expected)-3, load_bytes=total,
                reserved_bytes=capacity, span_bytes=span, end_margin_bytes=capacity-span)


def audit(data, regions):
    parts = files(data)
    report = {}
    for name, path, count, machine in (("adsp", "/reserved-memory/adspslpi_region@9df00000", 57, 164),
                                       ("adsp_dtb", "/reserved-memory/q6_adsp_dtb_region@9de80000", 3, 1)):
        group = {k.split(".", 1)[1]: v for k, v in parts.items() if k.startswith(name+".")}
        report[name] = verify(group, regions[path], count, machine)
    return dict(files=len(parts), images=report, firmware_authentication_verified=False,
                adsp_started=False, native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ota", type=Path)
    print(json.dumps(audit(prefix(parser.parse_args().ota), record("adsp-route")["reservations"]), indent=2))
