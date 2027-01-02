# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable GPT media for virtual Recovery. No physical block device inputs."""
from struct import pack, pack_into
from zlib import crc32
from uuid import UUID
from device import require
from lp_lab import M, metadata, seal

DYNAMIC = ("odm", "product", "system", "system_dlkm", "system_ext", "vendor", "vendor_dlkm")
TABLE = 65536
SUPER = 16384*M


def layout(parts):
    volumes = {"vxota": 2100*M, "metadata": 128*M, "super": SUPER}
    for name, info in sorted(parts.items()):
        if name not in DYNAMIC:
            for suffix in ("_a", "_b"):
                volumes[name+suffix] = (info["size"]+M-1)//M*M
    result = {}
    start = M
    for name, size in volumes.items():
        require(size > 0 and len(name) <= 35 and name.isascii() and
                name.replace("_", "").isalnum(), "invalid GPT partition")
        result[name] = (start, size)
        start += size
    return result


def gpt(volumes):
    entries = bytearray(128*128)
    last = (max(start+size for start,size in volumes.values())+M)//512-1
    kind = UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
    for i, (name, (start,size)) in enumerate(volumes.items()):
        pack_into("<16s16sQQQ72s", entries, i*128, kind, UUID(int=i+2).bytes_le,
                  start//512, (start+size)//512-1, 0, name.encode("utf-16le"))
    mbr = bytearray(512)
    pack_into("<B3xB3xII",mbr,446,0,0xee,1,last)
    mbr[510:]=b"\x55\xaa"
    yield 0,mbr
    for here,there,array in ((1,last,2),(last,1,last-32)):
        h=bytearray(512)
        pack_into("<8sIIIIQQQQ16sQIII",h,0,b"EFI PART",65536,92,0,0,here,there,
                  34,last-33,UUID(int=1).bytes_le,array,128,128,crc32(entries))
        pack_into("<I",h,16,crc32(h[:92]))
        yield array*512,entries
        yield here*512,h


def baseline():
    # Keep B deliberately small. Its data are sentinels, not a crDroid installation.
    geo = seal(bytearray(pack("<II32xIII",0x616c4467,52,TABLE,3,4096)),8)
    prefix=bytearray(M)
    for pos in (4096,8192):
        prefix[pos:pos+len(geo)]=geo
    n=len(DYNAMIC)
    tables=[
        b"".join(pack("<36sIIII",(name+"_b").encode(),1,i,1,1) for i,name in enumerate(DYNAMIC)),
        b"".join(pack("<QIQI",2048,0,(i+1)*2048,0) for i in range(n)),
        pack("<36sIQ",b"default",0,0)+pack("<36sIQ",b"qti_dynamic_partitions_b",0,SUPER-4*M),
        pack("<QIIQ36sI",2048,M,0,SUPER,b"super",0)]
    blob=metadata(tables,[n,n,2,1])
    for i in range(6):
        pos=12288+i*TABLE
        prefix[pos:pos+len(blob)]=blob
    return prefix+b"".join(bytes([i+1])*M for i in range(n))
