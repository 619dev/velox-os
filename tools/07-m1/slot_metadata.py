# SPDX-License-Identifier: AGPL-3.0-only
"""Compare AVB descriptors in already matched local PJD110 images. No device I/O."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from boot_backup import PARTS, digest, read_manifest
from device import require
from rehearse import record

CHAIN = {"boot": 4, "dtbo": 3, "recovery": 1, "vbmeta_system": 2, "vbmeta_vendor": 5}


def section(data, offset, length):
    require(0 <= offset < len(data) and 0 < length <= len(data)-offset, "out of bounds")
    return data[offset:offset+length]


def metadata(raw):
    require(256 <= len(raw) <= 65536 and raw[:4] == b"AVB0", "unexpected metadata")
    auth, size = struct.unpack_from(">QQ", raw, 12)
    aux = section(raw, 256+auth, size)
    key = section(aux, *struct.unpack_from(">QQ", raw, 64))
    desc = section(aux, *struct.unpack_from(">QQ", raw, 96))
    rollback, flags = struct.unpack_from(">QI", raw, 112)
    chains, hashes = {}, {}
    while desc:
        kind, n = struct.unpack(">QQ", section(desc, 0, 16))
        require(n % 8 == 0 and n <= len(desc)-16, "invalid descriptor")
        row, desc = desc[:16+n], desc[16+n:]
        if kind == 4:
            index, length, count = struct.unpack(">III", section(row, 16, 12))
            name = section(row, 92, length).decode("ascii")
            require(name not in chains and name in CHAIN and index == CHAIN[name], "unexpected chain")
            chains[name] = section(row, 92+length, count)
        elif kind == 2:
            length, salt, count = struct.unpack(">III", section(row, 56, 12))
            name = section(row, 132, length).decode("ascii")
            require(name not in hashes and row[24:56].rstrip(b"\0") == b"sha256" and
                    salt == count == 32, "unexpected image hash")
            hashes[name] = (struct.unpack_from(">Q", row, 16)[0], section(row, 132+length, salt),
                            section(row, 132+length+salt, count))
        else:
            require(kind == 0, "unreviewed descriptor")
    return key, rollback, flags, chains, hashes


def matches(path, info):
    length, salt, expected = info
    require(0 < length <= path.stat().st_size, "invalid extent")
    h = hashlib.sha256(salt)
    with path.open("rb") as f:
        while length:
            chunk = f.read(min(1048576, length))
            require(chunk, "short image")
            h.update(chunk)
            length -= len(chunk)
    return h.digest() == expected


def profile(folder, manifest):
    for name in PARTS:
        path = folder/(name+".img")
        entry = manifest[name]
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == entry["size"] and
                digest(path) == entry["sha256"], "image changed: "+name)
    _, _, flags, chains, hashes = metadata((folder/"vbmeta.img").read_bytes())
    require(chains.keys() == CHAIN.keys() and set(hashes) == {"vendor_boot", "init_boot"}, "wrong root")
    direct = {name: matches(folder/(name+".img"), info) for name, info in hashes.items()}
    children = {}
    for name in ("boot", "dtbo", "recovery"):
        path = folder/(name+".img")
        with path.open("rb") as f:
            end = f.seek(-64, 2)
            magic, major, minor, original, start, length = struct.unpack(">4sIIQQQ28x", f.read(64))
            require((magic, major, minor) == (b"AVBf", 1, 0) and 0 < original <= start <= end-length
                    and 256 <= length <= 65536, "invalid footer")
            f.seek(start)
            key, rollback, _, nested, signed = metadata(f.read(length))
        require(not nested and set(signed) == {name} and signed[name][0] == original, "wrong child")
        children[name] = dict(key_matches_parent=key == chains[name], rollback_index=rollback,
                              location=CHAIN[name], content_matches=matches(path, signed[name]))
    return dict(flags=flags, direct_hash_matches=direct, children=children)


def compare(a, b):
    local = json.loads((a/"extents.json").read_text())
    require(local["slot"] == "a" and set(local["images"]) == set(PARTS), "wrong A set")
    return dict(a=profile(a, local["images"]), b=profile(b, read_manifest(b)["images"]),
                signature_verified=False, device_rollback_counters_known=False,
                boot_verified=False, restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("a", type=Path)
    parser.add_argument("b", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.a.resolve(), args.b.resolve()), indent=2))
