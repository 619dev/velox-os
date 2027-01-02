# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable LP 10.2 super fixture. No device inputs."""
from hashlib import sha256
from struct import pack, pack_into

M = 1 << 20


def seal(data, offset):
    data[offset:offset+32] = sha256(data).digest()
    return data


def metadata(tables, counts):
    data = b"".join(tables)
    h = bytearray(256)
    pack_into("<IHHI32xI32s",h,0,0x414c5030,10,2,256,len(data),sha256(data).digest())
    offset=0
    for i, (part,count) in enumerate(zip(tables,counts)):
        pack_into("<III",h,80+i*12,offset,count,len(part)//count)
        offset+=len(part)
    pack_into("<I",h,128,1)
    return seal(h,12)+data


def super_image(image, *, updated=False, fault=None, preserve_base=False):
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
    header = metadata(tables, [1,2,1,1])
    # A separate B map occupies the 1 MiB gap. Only its second extent
    # aliases A in the conflict case, with checksums valid on both copies.
    gap = (tail+1)*sectors
    other = [
        pack("<36sIIII", b"system_b",1,0,1,0)+pack("<36sIIII", b"vendor_b",1,1,1,0),
        pack("<QIQI",sectors//2,0,gap,0)+
        pack("<QIQI",sectors//2,0,sectors if fault=="alias_b" else gap+sectors//2,0),
        pack("<36sIQ",b"qti_dynamic_partitions_b",0,M), tables[3]]
    preserved = metadata(other, [2,2,1,1])
    prefix=bytearray(M)
    for start in (4096,8192):
        prefix[start:start+len(geo)]=geo
    for start in (12288,12288+3*65536):
        prefix[start:start+len(header)]=header
        prefix[start+65536:start+65536+len(preserved)]=preserved
    if fault=="backup_b":
        prefix[12288+4*65536+256]^=1
    if fault=="backup":
        prefix[12288+3*65536+256]^=1
    if updated and not preserve_base:
        image=bytes(4096)+image[4096:]
    return prefix+image[split*M:]+bytes([0x5a])*M+image[:split*M]
