"""Validate the observed split image layout without loading any image."""
import argparse
import hashlib
import json
from pathlib import Path
from struct import unpack_from

from device import PROFILE, require


def aligned(value):
    return (value + 4095) & ~4095


def parse(name, head, size):
    require(len(head) == 4096 and size >= 4096, "short header")
    if name in ("boot", "init_boot", "recovery"):
        kernel, ramdisk, _, header = unpack_from("<4I", head, 8)
        version, = unpack_from("<I", head, 40)
        require(head[:8] == b"ANDROID!" and version == 4 and header == 1584, "expected Android v4")
        require((kernel > 0) == (name == "boot") and (ramdisk > 0) == (name != "boot"),
                "expected split kernel and ramdisks")
        require(4096 + aligned(kernel) + aligned(ramdisk) <= size, "image too short")
        return dict(version=version, kernel_bytes=kernel, ramdisk_bytes=ramdisk)
    if name == "vendor_boot":
        version, page, _, _, ramdisk = unpack_from("<5I", head, 8)
        header, dtb, _, table, count, entry, config = unpack_from("<IIQIIII", head, 2096)
        require(head[:8] == b"VNDRBOOT" and (version, page, header) == (4, 4096, 2128),
                "unexpected vendor boot format")
        require(ramdisk and dtb and count and entry == 108 and table == count * entry and
                4096 + aligned(ramdisk) + aligned(dtb) + aligned(table) + config <= size, "vendor bounds")
        return dict(version=version, ramdisk_bytes=ramdisk, fragments=count, dtb_bytes=dtb,
                    bootconfig_bytes=config)
    if name == "dtbo":
        magic, total, header, entry, count, start = unpack_from(">6I", head)
        require(magic == 0xd7b7ab1e and header == entry == 32 and count and
                start >= header and start + count * entry <= total <= size, "DTBO bounds")
        return dict(entries=count)
    auth, aux = unpack_from(">QQ", head, 12)
    require(name == "vbmeta" and head[:4] == b"AVB0" and 256 + auth + aux <= size, "vbmeta bounds")
    return dict(magic="AVB0")


def layout(report, folder):
    result = {}
    for name in PROFILE["support"]:
        path = folder / (name + ".img")
        info = report["partitions"][name]
        require(not path.is_symlink() and path.is_file() and path.stat().st_size == info["size"], name)
        with path.open("rb") as stream:
            head = stream.read(4096)
            stream.seek(0)
            require(hashlib.file_digest(stream, "sha256").hexdigest() == info["sha256"], name + " changed")
        result[name] = parse(name, head, info["size"])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("images", type=Path)
    args = parser.parse_args()
    print(json.dumps(layout(json.loads(args.report.read_text()), args.images), indent=2, sort_keys=True))
