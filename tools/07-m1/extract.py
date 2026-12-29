"""Offline, bounded extraction for the observed full waffle OTA. Never access ADB."""
import argparse
import bz2
import hashlib
import json
import lzma
from pathlib import Path
import struct
import tempfile
import zipfile

from device import PROFILE, check, require
from kit import fields, inspect, selected, verify


def decode(op, blob, length):
    require(0 < length <= 4 * 1024**2, "invalid output size")
    if op == 0:
        result = blob
    else:
        require(op in (1, 8), "unsupported OTA operation")
        decoder = (bz2.BZ2Decompressor() if op == 1 else
                   lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128 * 1024**2))
        result = decoder.decompress(blob, max_length=length + 1)
        require(decoder.eof and not decoder.unused_data, "incomplete or trailing data")
    require(len(result) == length, "output length mismatch")
    return result


def operations(manifest, found, *, firmware=()):
    require(selected(manifest, {3: 0}).get(3, 4096) == 4096, "unexpected block size")
    require(set(firmware) <= {"abl", "xbl_config", "uefi"}, "unexpected firmware selection")
    jobs = []
    for tag, wire, part in fields(manifest):
        if tag != 13:
            continue
        name = selected(part, {1: 2})[1].decode("ascii")
        if name not in (firmware or PROFILE["support"]):
            continue
        size = found[name]["size"]
        require(size <= 256 * 1024**2, "partition too large")
        position = 0
        for key, kind, raw in fields(part):
            if key != 8:
                continue
            require(kind == 2, "bad operation")
            op = selected(raw, {1: 0, 2: 0, 3: 0, 6: 2, 8: 2})
            extent = selected(op[6], {1: 0, 2: 0})
            length = extent[2] * 4096
            require(extent[1] * 4096 == position and 0 < length <= 4 * 1024**2,
                    "noncontiguous destination")
            require(0 < op[3] <= 5 * 1024**2 and len(op[8]) == 32, "bad blob")
            jobs.append((op[2], op[3], name, position, length, op[1], op[8]))
            position += length
        require(position == size, "incomplete " + name)
    return sorted(jobs)


def unpack(archive, found, folder, *, firmware=()):
    with archive.open("payload.bin") as stream:
        _, _, length, signatures = struct.unpack(">4sQQI", stream.read(24))
        manifest = stream.read(length)
        cursor = 24 + length + signatures
        for offset, size, name, position, length, code, digest in operations(manifest, found, firmware=firmware):
            gap = cursor + offset - stream.tell()
            require(gap >= 0, "overlapping payload")
            while gap:
                chunk = stream.read(min(gap, 1024**2))
                require(chunk, "short payload")
                gap -= len(chunk)
            blob = stream.read(size)
            require(len(blob) == size and hashlib.sha256(blob).digest() == digest, "blob digest")
            with (folder / (name + ".img")).open("ab") as dest:
                require(dest.tell() == position, "out-of-order write")
                dest.write(decode(code, blob, length))


def extract(data, ota, folder):
    props = check(data)
    require(ota.is_file() and not folder.exists() and not folder.is_symlink(), "need ZIP and fresh directory")
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        staging = Path(tmp) / "images"
        staging.mkdir(mode=0o700)
        with zipfile.ZipFile(ota) as archive:
            found, digest = inspect(archive, props)
            unpack(archive, found, staging)
        report = verify(data, ota, staging)
        require(report["payload_sha256"] == digest, "payload changed")
        staging.rename(folder)
        return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("device", "ota", "images"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(extract(json.loads(args.device.read_text()), args.ota, args.images),
                         indent=2, sort_keys=True))
    except (ValueError, KeyError, OSError, TypeError, zipfile.BadZipFile, lzma.LZMAError) as exc:
        parser.error(str(exc))
