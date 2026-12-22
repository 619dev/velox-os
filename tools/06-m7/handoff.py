"""Read-only preflight for the lab's two-root ARM64 GPT layout."""
import hashlib
import struct
import zlib
from pathlib import Path
from uuid import UUID

from board import extlinux

HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")
ENTRY = struct.Struct("<16s16sQQQ72s")
LINUX = UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le


def check(ok, message):
    if not ok:
        raise ValueError(message)


def table(f, last, primary):
    here, other, start = (1, last, 2) if primary else (last, 1, last - 32)
    f.seek(here * 512)
    h = bytearray(f.read(HEADER.size))
    check(len(h) == HEADER.size, "short GPT")
    magic, version, size, crc, reserved, this, peer, lo, hi, disk, lba, n, width, checksum = HEADER.unpack(h)
    struct.pack_into("<I", h, 16, 0)
    check(magic == b"EFI PART" and version == 65536 and size == HEADER.size and
          not reserved and crc == zlib.crc32(h), "GPT header")
    check((this, peer, lo, hi, lba, n, width) == (here, other, 34, last-33, start, 128, 128)
          and any(disk), "GPT layout")
    f.seek(lba * 512)
    data = f.read(n * width)
    check(len(data) == n * width and checksum == zlib.crc32(data), "GPT entries")
    return disk, data


def preflight(image, slot, trusted, console="ttyAMA0"):
    check(image.is_file() and image.stat().st_size % 512 == 0, "expected disk image")
    last = image.stat().st_size // 512 - 1
    check(last > 67 and slot in ("A", "B"), "invalid disk or slot")
    with image.open("rb") as f:
        mbr = f.read(512)
        check(mbr[510:] == b"\x55\xaa" and mbr[450] == 238, "protective MBR")
        disk, data = table(f, last, True)
        check((disk, data) == table(f, last, False), "conflicting GPT")
        check(not any(data[256:]), "unexpected partitions")
        ids = {}
        previous = 33
        for i, name in enumerate(("A", "B"), 1):
            kind, guid, start, end, flags, label = ENTRY.unpack_from(data, (i-1)*128)
            check(kind == LINUX and guid != disk and not flags and
                  label == name.encode("utf-16le").ljust(72, b"\0"), "root identity")
            check(previous < start <= end <= last-33 and not start % 2048, "root bounds")
            previous = end
            ids[name] = str(UUID(bytes_le=guid))
            if slot == name:
                number = i
                offset, length = start * 512, (end-start+1) * 512
        config = extlinux(slot, ids, console)
        f.seek(offset)
        digest = hashlib.sha256()
        while length:
            chunk = f.read(min(length, 1048576))
            check(chunk, "short partition")
            digest.update(chunk)
            length -= len(chunk)
        check(digest.hexdigest() == trusted, "root digest")
        return number, config


def with_dtb(stanza, directory, pins):
    """Check a separate, offline ARM64 boot directory against independently supplied hashes."""
    names = {"Image", "initrd.img", "board.dtb"}
    expected = {}
    for line in pins.read_text().splitlines():
        digest, name = line.split()
        check(name in names and name not in expected, "boot manifest")
        expected[name] = digest
    check(set(expected) == names, "missing boot file")
    for name in sorted(names):
        path = directory / name
        check(path.is_file() and not path.is_symlink() and path.stat().st_size, "boot file")
        with path.open("rb") as f:
            header = f.read(64)
            f.seek(0)
            check(hashlib.file_digest(f, "sha256").hexdigest() == expected[name], "boot digest")
        if name == "Image":
            check(header[56:60] == b"ARM\x64", "ARM64 kernel")
        if name == "board.dtb":
            check(len(header) >= 40, "short DTB")
            magic, size, tree, strings, reserve, version, compat, _, ns, nt = struct.unpack_from(
                ">10I", header)
            check(magic == 0xd00dfeed and 40 <= size <= path.stat().st_size and
                  version == 17 and compat <= version and 40 <= reserve <= size-16 and
                  40 <= tree < tree + nt <= strings < strings + ns <= size, "DTB header")
    return stanza.replace("  APPEND ", "  FDT /board.dtb\n  APPEND ")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Check a GPT image and preview extlinux settings")
    parser.add_argument("image", type=Path)
    parser.add_argument("slot", choices=("A", "B"))
    parser.add_argument("sha256", help="selected root digest from verified manifest")
    parser.add_argument("--console", choices=("ttyAMA0", "ttyS0"), default="ttyAMA0")
    parser.add_argument("--boot-files", nargs=2, type=Path, metavar=("DIRECTORY", "SHA256SUMS"))
    args = parser.parse_args()
    _, stanza = preflight(args.image, args.slot, args.sha256, args.console)
    if args.boot_files:
        stanza = with_dtb(stanza, *args.boot_files)
    print(stanza, end="")
