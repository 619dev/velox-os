"""Inspect only the approved init_boot_b in memory. Never extract or execute files."""
import base64
import ctypes
import ctypes.util
import hashlib
import json
import re
import shlex
import stat
import sys
import zlib
from pathlib import Path

from device import adb, require, usb_shell
from initrd_range import cell, check_identity, compare
from layout import aligned, parse
from rehearse import record

LIMIT = 32 << 20
PART = "/dev/block/by-name/init_boot_b"


def decode(data, *, limit=LIMIT):
    require(0 < limit <= 64 << 20, "invalid archive limit")
    if data.startswith(b"\x1f\x8b"):
        stream = zlib.decompressobj(31)
        raw = stream.decompress(data, limit)
        require(stream.eof and not any(stream.unused_data), "invalid gzip stream")
        return "gzip", raw
    require(data.startswith(bytes.fromhex("02214c18")), "unsupported ramdisk format")
    lib = ctypes.CDLL(ctypes.util.find_library("lz4") or "/opt/homebrew/lib/liblz4.dylib")
    buf = ctypes.create_string_buffer(8 << 20)
    pos, raw = 4, bytearray()
    while pos < len(data):
        size = int.from_bytes(data[pos:pos+4], "little")
        pos += 4
        require(0 < size <= len(data)-pos, "invalid block")
        n = lib.LZ4_decompress_safe(data[pos:pos+size], buf, size, len(buf))
        require(0 < n <= limit-len(raw), "bad LZ4 output")
        raw.extend(buf.raw[:n])
        pos += size
    return "legacy-lz4", bytes(raw)


def entries(raw, *, metadata=None):
    files = {}
    i = 0
    while i < len(raw):
        require(raw[i:i+6] in (b"070701", b"070702") and i+110 <= len(raw), "invalid newc")
        mode, size, length = [int(raw[i+j:i+j+8], 16) for j in (14, 54, 94)]
        i_header = i
        i += 110
        require(0 < length <= 4096 and i+length <= len(raw) and raw[i+length-1] == 0, "bad name")
        name = raw[i:i+length-1].lstrip(b"/")
        while name.startswith(b"./"):
            name = name[2:]
        i = (i+length+3) & ~3
        require(0 <= size <= len(raw)-i, "bad file size")
        if name == b"TRAILER!!!":
            require(not size and not any(raw[i:]), "extra archive")
            return files
        # The OTA repeats directories. Repeated regular files would obscure
        # which startup entry survives unpacking, so reject those.
        duplicate_dir = name in files and stat.S_ISDIR(mode) and stat.S_ISDIR(files[name][0])
        require((name not in files or duplicate_dir) and len(files) < 65536, "ambiguous archive")
        if metadata is not None:
            require(b"\0" not in name and all(x not in (b"", b".", b"..") for x in name.split(b"/")),
                    "noncanonical archive path")
            metadata[name] = tuple(int(raw[i_header+j:i_header+j+8], 16) for j in (22, 30, 38, 78, 86))
        files[name] = mode, size, hashlib.sha256(raw[i:i+size]).digest()
        i = (i+size+3) & ~3
    raise ValueError("missing archive trailer")


def inspect(image, stock, chosen):
    head = parse("init_boot", image[:4096], len(image))
    size = head["ramdisk_bytes"]
    other = record("layout")
    old = other["init_boot"]["ramdisk_bytes"]
    growth = aligned(size)-aligned(old)
    result = dict(header=head, header_except_length_matches=image[:12]+image[16:4096] ==
                  stock[:12]+stock[16:4096], ota_digest_match=hashlib.sha256(image).digest() ==
                  hashlib.sha256(stock).digest(), padding_zero=not any(image[4096+size:4096+aligned(size)]),
                  copy_growth_bytes=growth, chosen_matches_previous=chosen == record("initrd-range"),
                  remaining_bytes_after_vendor_and_generic=chosen["initrd_bytes"] -
                  other["vendor_boot"]["ramdisk_bytes"] - aligned(size),
                  start_delta_after_growth=chosen["start_delta_bytes"]+growth)
    fmt, raw = decode(image[4096:4096+size])
    files = entries(raw)
    original = entries(decode(stock[4096:4096+old])[1])
    mode, length, _ = files.get(b"init", (0, 0, None))
    result.update(compression=fmt, init_bytes=length, init_regular=stat.S_ISREG(mode),
                  init_matches_ota=files.get(b"init") == original[b"init"],
                  velox_entry_present=b"velox-init" in files,
                  added_entries=len(files.keys()-original.keys()), removed_entries=len(original.keys()-files.keys()),
                  changed_entries=sum(files[k] != original[k] for k in files.keys() & original.keys()))
    return result


def observe(stock, run=adb):
    expected = record("receipt")["partitions"]["init_boot"]
    require(len(stock) == expected["size"] == 8388608 and
            hashlib.sha256(stock).hexdigest() == expected["sha256"], "wrong OTA")
    shell = usb_shell(run)
    check_identity(shell)
    node = shell("readlink", "-f", PART)
    require(re.fullmatch(r"/dev/block/sd[a-z][1-9][0-9]*", node), "wrong B link")

    def root(cmd):
        return shell("su -c " + shlex.quote(cmd))

    require(root("blockdev --getsize64 " + PART) == "8388608", "wrong capacity")
    cells = root(" && ".join("od -An -tx1 /sys/firmware/devicetree/base/chosen/linux,initrd-" + key
                            for key in ("start", "end"))).splitlines()
    require(len(cells) == 2, "missing addresses")
    chosen = compare(cell(cells[0]), cell(cells[1]), record("window"))
    encoded = root("dd if=" + PART + " bs=4096 count=2048 2>/dev/null | base64")
    image = base64.b64decode("".join(encoded.split()), validate=True)
    require(len(image) == len(stock) and shell("readlink", "-f", PART) == node, "inconsistent read")
    check_identity(shell)
    return inspect(image, stock, chosen)


if __name__ == "__main__":
    print(json.dumps(observe(Path(sys.argv[1]).read_bytes()), indent=2, sort_keys=True))
