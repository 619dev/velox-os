# SPDX-License-Identifier: AGPL-3.0-only
"""Full CrAU v2 builder for the pinned waffle firmware. No source extents."""
import base64
import hashlib
import lzma
import struct
import subprocess

from images import digest, require
from extract import decode
from kit import fields, selected, targets

HEADER = struct.Struct(">4sQQI")
SIG = 267
BLOCK = 4096
CHUNK = 4 << 20
sha = hashlib.sha256


def integer(n):
    require(0 <= n < 2**64, "uint64")
    return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + integer(n >> 7)


def field(tag, value):
    if isinstance(value, int):
        return integer(tag << 3) + integer(value)
    if isinstance(value, str):
        value = value.encode()
    return integer((tag << 3) | 2) + integer(len(value)) + value


def header(stream):
    raw = stream.read(24)
    magic, version, length, size = HEADER.unpack(raw)
    require((magic, version, size) == (b"CrAU", 2, SIG) and 0 < length < 64 << 20, "header")
    manifest = stream.read(length)
    values = selected(manifest, {3: 0, 4: 0, 5: 0, 12: 0, 14: 0, 15: 2, 18: 2})
    require(len(manifest) == length and values[3] == BLOCK and values[5] == SIG and
            values[12] == 0 and len(targets(manifest)) == 40, "full update required")
    return raw + manifest, values


def parts(manifest):
    for tag, _, part in fields(manifest):
        if tag == 13:
            yield selected(part, {1: 2})[1].decode(), part


def operations(part):
    pos = 0
    for tag, _, op in fields(part):
        if tag != 8:
            continue
        data = selected(op, {1: 0, 2: 0, 3: 0, 6: 2, 8: 2})
        dest = selected(data[6], {1: 0, 2: 0})
        size = dest[2] * BLOCK
        require(data[1] in (0, 1, 8) and dest[1] * BLOCK == pos and
                0 < size <= CHUNK and 0 < data[3] <= CHUNK, "operation layout")
        yield data, size
        pos += size
    info = selected(selected(part, {7: 2})[7], {1: 0})
    require(pos == info[1], "partition coverage")


def read_blob(stream, op):
    blob = stream.read(op[3])
    require(len(blob) == op[3] and sha(blob).digest() == op[8], "bad operation digest")
    return blob


def extract_inputs(stream, manifest, work):
    start = len(manifest) + 24 + SIG
    for name, part in parts(manifest):
        if name in ("init_boot", "recovery", "vendor_boot", "system_dlkm", "vbmeta", "vbmeta_system"):
            with (work / (name + ".img")).open("wb") as dst:
                for op, size in operations(part):
                    stream.seek(start + op[2])
                    dst.write(decode(op[1], read_blob(stream, op), size))


def operation(out, kind, dest, blob):
    raw = field(1, kind) + field(2, out.tell()) + field(3, len(blob))
    out.write(blob)
    return field(8, raw + field(6, dest) + field(8, sha(blob).digest()))


def replacement(path, out):
    size = path.stat().st_size
    require(size and not size % BLOCK, "unaligned replacement")
    result = field(7, field(1, size) + field(2, bytes.fromhex(digest(path))))
    with path.open("rb") as src:
        for offset in range(0, size, CHUNK):
            raw = src.read(CHUNK)
            dest = field(1, offset // BLOCK) + field(2, len(raw) // BLOCK)
            blob = lzma.compress(raw, check=lzma.CHECK_CRC32, preset=1)
            result += operation(out, 8, dest, blob) if len(blob) < len(raw) else operation(out, 0, dest, raw)
    return result


def rewrite(stream, manifest, values, changed, out, *, compact=False):
    body = bytearray()
    stream.seek(24 + len(manifest) + SIG)
    cursor = 0
    for name, part in parts(manifest):
        p = selected(part, {1: 2, 7: 2, 17: 2})
        row = field(1, name)
        if name in changed:
            row += replacement(changed[name], out)
        else:
            row += field(7, p[7])
        for op, length in operations(part):
            require(op[2] == cursor, "non-contiguous source")
            blob = read_blob(stream, op)
            cursor += len(blob)
            if name not in changed:
                kind = op[1]
                if compact and kind == 1 and name not in ("odm","vendor","system_dlkm","vendor_dlkm"):
                    raw = decode(kind, blob, length)
                    packed = lzma.compress(raw, check=lzma.CHECK_CRC32, preset=1)
                    kind, blob = (8, packed) if len(packed) < length else (0, raw)
                row += operation(out, kind, op[6], blob)
        if 17 in p:
            row += field(17, p[17])
        body.extend(field(13, row))
    require(cursor == values[4], "source signature offset")
    # Exclude Android postinstall actions and APEX inventory.
    m = field(3, BLOCK) + field(4, out.tell()) + field(5, SIG) + field(12, 0) + body
    m += b"".join(field(n, values[n]) for n in (14, 15, 18))
    return HEADER.pack(b"CrAU", 2, len(m), SIG) + m


def signature(key, value):
    raw = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-inkey", key,
                                   "-pkeyopt", "digest:sha256"], input=value)
    require(len(raw) == 256, "RSA2048 required")
    return field(1, field(2, raw) + b"\x1d" + struct.pack("<I", len(raw)))


def write(dst, meta, blobs, key):
    signed = sha(meta)
    whole = sha()
    count = 0

    def send(buf):
        nonlocal count
        count += len(buf)
        whole.update(buf)
        dst.write(buf)

    send(meta)
    send(signature(key, signed.digest()))
    blobs.seek(0)
    while chunk := blobs.read(CHUNK):
        signed.update(chunk)
        send(chunk)
    send(signature(key, signed.digest()))
    return (f"FILE_HASH={base64.b64encode(whole.digest()).decode()}\nFILE_SIZE={count}\n"
            f"METADATA_HASH={base64.b64encode(sha(meta).digest()).decode()}\n"
            f"METADATA_SIZE={len(meta)}\n").encode()
