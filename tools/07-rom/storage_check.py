# SPDX-License-Identifier: AGPL-3.0-only
"""Read back the synthetic disk after stopping QEMU. Never open device nodes."""
from hashlib import sha256
from struct import unpack_from

from device import require
from storage_layout import DYNAMIC, M, SUPER, TABLE, baseline, gpt, layout


def read(f, offset, length):
    f.seek(offset)
    data = f.read(length)
    require(len(data)==length, "short virtual disk")
    return data


def table(block):
    require(len(block)==TABLE and unpack_from("<I",block)[0]==0x414c5030,"LP magic")
    size, = unpack_from("<I",block,8)
    length, = unpack_from("<I",block,44)
    require(size in (128,256) and length<=TABLE-size,"LP header")
    header=bytearray(block[:size])
    header[12:44]=bytes(32)
    data=block[size:size+length]
    require(sha256(header).digest()==block[12:44] and sha256(data).digest()==block[48:80],"LP digest")
    def rows(index,width):
        offset,count,stride=unpack_from("<III",block,80+12*index)
        require(stride==width and offset+count*stride<=length,"LP bounds")
        return [data[i:i+width] for i in range(offset,offset+count*stride,stride)]
    extents=rows(1,24)
    result={}
    for row in rows(0,52):
        name=row[:36].split(b"\0")[0].decode("ascii")
        first,count=unpack_from("<II",row,40)
        require(name not in result and first+count<=len(extents),"LP name/range")
        result[name]=[]
        for extent in extents[first:first+count]:
            n,kind,start,dev=unpack_from("<QIQI",extent)
            require(kind==dev==0 and start>=2048 and n and (start+n)*512<=SUPER,"LP extent")
            result[name].append((start*512,n*512))
    return result


def matches(f, spans, info):
    if sum(n for _,n in spans)!=info["size"]:
        return False
    h=sha256()
    for offset,size in spans:
        while size:
            chunk = min(size,4*M)
            h.update(read(f,offset,chunk))
            size-=chunk
            offset+=chunk
    return h.hexdigest()==info["sha256"]


def kernel_cow(f, spans):
    # dm-snap-persistent.c disk_header and disk_exception. Offsets in
    # metadata refer to the logical COW device, not the backing super disk.
    def piece(pos,size):
        for offset,n in spans:
            if pos<n:
                require(pos+size<=n, "split COW chunk")
                return read(f,offset+pos,size)
            pos-=n
        raise ValueError("COW range")
    magic,valid,version,sectors=unpack_from("<IIII",piece(0,16))
    if magic!=0x70416e53:
        return None
    require(valid==version==1 and 8<=sectors<=256 and not sectors&(sectors-1),"COW header")
    chunk=sectors*512
    limit=sum(n for _,n in spans)//chunk
    stride=chunk//16+1
    mapping={}
    used=set()
    for area in range(1,limit,stride):
        data=piece(area*chunk,chunk)
        for i in range(0,chunk,16):
            old,new=unpack_from("<QQ",data,i)
            if new==0:
                return mapping
            require(1<new<limit and new%stride!=1 and new not in used and old not in mapping,
                    "COW exception")
            used.add(new)
            mapping[old]=new
    return mapping


def effective_spans(origin, cow, chunk, mapping):
    """Translate snapshot chunks and coalesce physically consecutive reads."""
    length=sum(n for _,n in origin)
    require(all(i*chunk<length for i in mapping), "exception outside origin")
    def address(spans,pos,n):
        for start,size in spans:
            if pos<size:
                require(pos+n<=size,"chunk split across extents")
                return start+pos
            pos-=size
        raise ValueError("missing snapshot extent")
    result=[]
    for pos in range(0,length,chunk):
        n=min(chunk,length-pos)
        index=mapping.get(pos//chunk)
        offset=address(origin,pos,n) if index is None else address(cow,index*chunk,n)
        if result and sum(result[-1])==offset:
            result[-1]=(result[-1][0],result[-1][1]+n)
        else:
            result.append((offset,n))
    return result


def shared_ranges(a, b):
    """Measure potential merge writes into B, even when all B bytes still match."""
    protected=[(start,start+size) for spans in b.values() for start,size in spans]
    shared={}
    occupied=[]
    for name,spans in a.items():
        overlap=0
        for start,size in spans:
            end=start+size
            require(all(end<=lo or start>=hi for lo,hi in occupied),"aliased A extents")
            occupied.append((start,end))
            overlap+=sum(max(0,min(end,hi)-max(start,lo)) for lo,hi in protected)
        if overlap:
            require(name in {part+"_a" for part in DYNAMIC},"snapshot storage aliases B")
            shared[name]=overlap
    return shared


def audit_disk(f,parts):
    volumes=layout(parts)
    base=volumes["super"][0]
    original=baseline()
    def lp(i):
        return read(f,base+12288+i*TABLE,TABLE)
    require(all(read(f,o,len(data))==data for o,data in gpt(volumes)),"GPT changed")
    for i in (1,4):
        start=12288+i*TABLE
        require(lp(i)==original[start:start+TABLE],"B LP changed")
    require(read(f,base+M,7*M)==original[M:],"B dynamic data changed")
    zero=bytes(M)
    for name,(pos,size) in volumes.items():
        if name.endswith("_b"):
            require(all(read(f,pos+i,M)==zero for i in range(0,size,M)), "B static data changed")
    require(lp(0)==lp(3),"A LP copies differ")
    a=table(lp(0))
    shared=shared_ranges(a,table(lp(1)))
    static=dynamic=0
    for name,info in parts.items():
        if name in DYNAMIC:
            spans=[(base+start,n) for start,n in a.get(name+"_a",[])]
            dynamic+=matches(f,spans,info)
        else:
            static+=matches(f,[(volumes[name+"_a"][0],info["size"])],info)
    cow=[span for name,spans in a.items() if name.endswith("-cow") for span in spans]
    magic=(0x436f77634f572121).to_bytes(8,"little")
    kernel=[]
    verified=0
    for name,spans in a.items():
        if name.endswith("-cow") and spans:
            mapping=kernel_cow(f,[(base+p,n) for p,n in spans])
            if mapping is not None:
                kernel.append(len(mapping))
                origin=[(base+p,n) for p,n in a[name[:-4]]]
                store=[(base+p,n) for p,n in spans]
                chunk=unpack_from("<I",read(f,store[0][0],16),12)[0]*512
                effective=effective_spans(origin,store,chunk,mapping)
                verified+=matches(f,effective,parts[name[:-6]])
    return dict(shared_base_bytes=shared,merge_may_overwrite_b=bool(shared),
                merge_verified=False,slot_switch_verified=False,snapshot_verified=verified,kernel_cow_headers=len(kernel),kernel_cow_exceptions=sum(kernel),gpt_match=True, b_static_match=True,b_dynamic_match=True,b_lp_match=True,
                a_lp_mirrors_match=True,a_logical_count=sum(name+"_a" in a for name in DYNAMIC),
                a_static_verified=static,a_dynamic_base_verified=dynamic,
                cow_allocated_bytes=sum(n for _,n in cow),
                cow_header_count=sum(read(f,base+pos,8)==magic for pos,_ in cow))
