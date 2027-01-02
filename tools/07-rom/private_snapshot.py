# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse out-of-place consolidation in a second sparse super, never the source."""
from struct import pack, unpack_from
from tempfile import NamedTemporaryFile

from device import require
from storage_check import effective_spans, kernel_cow, matches, read, shared_ranges, table
from storage_layout import DYNAMIC, M, SUPER, TABLE, metadata


def destinations(a,b,parts):
    # Conservatively reserve *all* existing extents, including the COW stores.
    # No attempt to reclaim holes if the contiguous tail is too small.
    shared_ranges(a,b)
    pos=max(start+n for view in (a,b) for spans in view.values() for start,n in spans)
    rows,extents=bytearray(),bytearray()
    for i,part in enumerate(DYNAMIC):
        pos=(pos+M-1)//M*M
        size=parts[part]["size"]
        require(size>0 and size%4096==0 and pos+size<=SUPER,"no private A space")
        rows+=pack("<36sIIII",(part+"_a").encode(),1,i,1,1)
        extents+=pack("<QIQI",size//512,0,pos//512,0)
        pos+=size
    groups=pack("<36sIQ",b"default",0,0)+pack("<36sIQ",b"qti_dynamic_partitions_a",0,SUPER-4*M)
    device=pack("<QIIQ36sI",2048,M,0,SUPER,b"super",0)
    result=metadata([rows,extents,groups,device],[len(DYNAMIC),len(DYNAMIC),2,1])
    require(len(result)<=TABLE,"private metadata too large")
    return bytes(result).ljust(TABLE,b"\0")


def rehearse(source,base,parts):
    # Source is a read-only handle to the verified disposable guest image.
    pos=12288
    original=read(source,base+pos,TABLE)
    b_header=read(source,base+pos+TABLE,TABLE)
    a,b=table(original),table(b_header)
    private=destinations(a,b,parts)
    output=table(private)
    require(not shared_ranges(output,b),"private A still shares B")
    require(set(a)=={p+"_a"+suffix for p in DYNAMIC for suffix in ("","-cow")},
            "unexpected source partitions")
    require(max(x+n for spans in b.values() for x,n in spans)<=8*M,"not the virtual B model")
    saved=read(source,base,8*M)
    with NamedTemporaryFile(dir="media",prefix="private-") as shadow:
        shadow.truncate(SUPER)
        shadow.write(saved)
        for part in DYNAMIC:
            name=part+"_a"
            origin=[(base+x,n) for x,n in a[name]]
            store=[(base+x,n) for x,n in a[name+"-cow"]]
            mapping=kernel_cow(source,store)
            require(mapping,"missing kernel snapshot")
            chunk=unpack_from("<I",read(source,store[0][0],16),12)[0]*512
            spans=effective_spans(origin,store,chunk,mapping)
            (start,length),=output[name]
            require(sum(n for _,n in spans)==length,"snapshot length")
            shadow.seek(start)
            for offset,size in spans:
                while size:
                    n=min(size,4*M)
                    shadow.write(read(source,offset,n))
                    offset+=n
                    size-=n
            require(matches(shadow,output[name],parts[part]),"bad private copy")
        require(read(shadow,0,len(saved))==saved,"premature metadata change")
        # Publish a mirrored A view in the shadow only, then restore both headers.
        for header in (private,original):
            for slot in (3,0):
                shadow.seek(pos+slot*TABLE)
                shadow.write(header)
            for slot in (0,3):
                require(read(shadow,pos+slot*TABLE,TABLE)==header,"bad A mirror")
            for slot in (1,4):
                require(read(shadow,pos+slot*TABLE,TABLE)==b_header,"bad B mirror")
            require(read(shadow,M,7*M)==saved[M:],"changed B bytes")
            if header==private:
                from snapshot_boot import boot_private
                desktop=boot_private(source,shadow,parts)
        require(read(shadow,0,len(saved))==saved,"LP rollback failed")
    return dict(private_boot=desktop,verified_private_targets=len(output),shared_bytes_after_copy=0,
                b_sentinels_preserved=True,shadow_headers_restored=True,
                in_place_merge=False,physical_rollback_verified=False)
