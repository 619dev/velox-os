"""ARM64 extlinux handoff and disposable 512-byte-sector GPT test fixture."""
from pathlib import Path
from uuid import UUID, uuid4
import struct
import zlib


def extlinux(slot, roots, console="ttyAMA0"):
    ids = {k: UUID(v) for k, v in roots.items()}
    if (set(ids) != {"A", "B"} or slot not in ids or len(set(ids.values())) != 2
            or any(not v.int for v in ids.values()) or console not in ("ttyAMA0", "ttyS0")):
        raise ValueError("invalid board configuration")
    return (f"DEFAULT velox-{slot}\nLABEL velox-{slot}\n"
            "  LINUX /Image\n  INITRD /initrd.img\n"
            f"  APPEND console={console} root=PARTUUID={ids[slot]} rootfstype=ext4 ro rootwait "
            f"systemd.mask=serial-getty@{console}.service systemd.log_target=console "
            "systemd.unit=multi-user.target\n")


def fixture(images):
    # Both ext4 roots are copied into a new regular file. Firmware supplies the DTB.
    entries = bytearray(128 * 128)
    disk = uuid4().bytes_le
    ids = {}
    start = 2048
    with Path("gpt.raw").open("xb") as out:
        for i, slot in enumerate(("A", "B")):
            image = images[slot]
            size = image.stat().st_size
            if not size or size % 1048576:
                raise ValueError("unaligned root")
            end = start + size // 512 - 1
            ids[slot] = str(uuid4())
            struct.pack_into("<16s16sQQQ72s", entries, 128*i,
                             UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le,
                             UUID(ids[slot]).bytes_le, start, end, 0, slot.encode("utf-16le"))
            out.seek(start * 512)
            with image.open("rb") as src:
                zero = bytes(1048576)
                while chunk := src.read(len(zero)):
                    if chunk == zero:
                        out.seek(len(chunk), 1)
                    else:
                        out.write(chunk)
            start = end + 1
        last = start + 32
        out.seek(446)
        out.write(struct.pack("<B3sB3sII", 0, b"\0\2\0", 238, b"\xff"*3, 1, last))
        out.seek(510)
        out.write(b"\x55\xaa")
        for here, other, table in [(1, last, 2), (last, 1, start)]:
            header = bytearray(512)
            struct.pack_into("<8sIIIIQQQQ16sQIII", header, 0, b"EFI PART", 65536,
                             92, 0, 0, here, other, 34, start-1, disk, table,
                             128, 128, zlib.crc32(entries))
            struct.pack_into("<I", header, 16, zlib.crc32(header[:92]))
            out.seek(here * 512)
            out.write(header)
            out.seek(table * 512)
            out.write(entries)
    return ids


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Preview one extlinux stanza, without installing it")
    parser.add_argument("slot", choices=["A", "B"])
    parser.add_argument("partuuid_a")
    parser.add_argument("partuuid_b")
    parser.add_argument("--console", default="ttyAMA0", choices=["ttyAMA0", "ttyS0"])
    args = parser.parse_args()
    print(extlinux(args.slot, {"A": args.partuuid_a, "B": args.partuuid_b}, args.console), end="")
