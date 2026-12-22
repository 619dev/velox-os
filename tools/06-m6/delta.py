"""Offline changed-block checkpoints. Store the returned digest separately."""
import os
import struct

from migrate import checksum, publish, require

BLOCK = 65536
HEADER = struct.Struct(">4sQ32s32s")
INDEX = struct.Struct(">Q")


def capture(base, current, patch):
    size = base.stat().st_size
    require(size == current.stat().st_size and size and not size % BLOCK, "volume size")
    tmp = patch.with_suffix(".building")
    require(len({p.resolve() for p in (base, current, patch, tmp)}) == 4, "alias")
    tmp.unlink(missing_ok=True)
    with base.open("rb") as old, current.open("rb") as new, tmp.open("xb") as out:
        out.write(HEADER.pack(b"M6D1", size, bytes.fromhex(checksum(base)),
                              bytes.fromhex(checksum(current))))
        for i in range(size // BLOCK):
            before, after = old.read(BLOCK), new.read(BLOCK)
            require(len(before) == len(after) == BLOCK, "short read")
            if before != after:
                out.write(INDEX.pack(i))
                out.write(after)
    digest = checksum(tmp)
    publish(tmp, patch)
    return digest


def restore(base, patch, expected, dest):
    """Private single-writer workspace. Only publish a fully reconstructed image."""
    tmp = dest.with_suffix(".rebuilding")
    require(len({p.resolve() for p in (base, patch, dest, tmp)}) == 4, "alias")
    require(checksum(patch) == expected, "checkpoint digest")
    with patch.open("rb") as src:
        header = src.read(HEADER.size)
        require(len(header) == HEADER.size, "short header")
        magic, size, old, new = HEADER.unpack(header)
        require(magic == b"M6D1" and size and not size % BLOCK and
                size == base.stat().st_size and checksum(base) == old.hex(), "wrong base")
        tmp.unlink(missing_ok=True)
        try:
            with base.open("rb") as original, tmp.open("xb") as out:
                previous = -1
                while record := src.read(INDEX.size):
                    require(len(record) == INDEX.size, "short index")
                    index, = INDEX.unpack(record)
                    require(previous < index < size // BLOCK, "block order")
                    for _ in range(previous + 1, index):
                        out.write(original.read(BLOCK))
                    data = src.read(BLOCK)
                    require(len(data) == BLOCK, "short block")
                    out.write(data)
                    original.seek(BLOCK, os.SEEK_CUR)
                    previous = index
                for _ in range(previous + 1, size // BLOCK):
                    out.write(original.read(BLOCK))
            require(checksum(tmp) == new.hex(), "reconstruction")
            publish(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)
