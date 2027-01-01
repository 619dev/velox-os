# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable LP 10.2 super fixture. No device inputs."""
from hashlib import sha256
from struct import pack, pack_into

M = 1 << 20


def seal(data, offset):
    data[offset:offset+32] = sha256(data).digest()
    return data


def super_image(image, *, updated=False, fault=None):
    if len(image) != 132*M:
        raise ValueError("unexpected system length")
    # Rotate the split to ensure no fixed offsets can satisfy both layouts.
    split = 48 if updated else 64
    tail = 132-split
    size = len(image)+2*M
    geo = seal(bytearray(pack("<II32xIII", 0x616c4467,52,65536,3,4096)),8)
    sectors = M//512
    tables = [
        pack("<36sIIII", b"system_a",5 if updated else 1,0,2,0),
        pack("<QIQI",split*sectors,0,(1 if fault=="overlap" else tail+2)*sectors,0) +
        pack("<QIQI",tail*sectors,0,sectors,0),
        pack("<36sIQ",b"qti_dynamic_partitions_a",0,len(image)),
        pack("<QIIQ36sI",sectors,M,0,size,b"super",0)]
    data = b"".join(tables)
    h = bytearray(256)
    pack_into("<IHHI32xI32s",h,0,0x414c5030,10,2,256,len(data),sha256(data).digest())
    offset=0
    for i, (part,count) in enumerate(zip(tables,[1,2,1,1])):
        pack_into("<III",h,80+i*12,offset,count,len(part)//count)
        offset+=len(part)
    pack_into("<I",h,128,1)
    header=seal(h,12)+data
    prefix=bytearray(M)
    for start in (4096,8192):
        prefix[start:start+len(geo)]=geo
    for start in (12288,12288+3*65536):
        prefix[start:start+len(header)]=header
    if fault=="backup":
        prefix[12288+3*65536+256]^=1
    if updated:
        image=bytes(4096)+image[4096:]
    return prefix+image[split*M:]+bytes(M)+image[:split*M]
