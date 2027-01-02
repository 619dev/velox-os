# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only shared extents experiment. No handset or physical block-device input."""
import json
from pathlib import Path
from struct import pack
from tempfile import NamedTemporaryFile
import zipfile

from images import SYSTEM, require
import payload
from storage_check import matches, read, shared_ranges, table
from storage_layout import DYNAMIC, M, SUPER, TABLE, baseline, metadata

SHARED=set(DYNAMIC)-set(SYSTEM)


def header(slot,regions):
    rows,extents=bytearray(),bytearray()
    for i,name in enumerate(DYNAMIC):
        start,size=regions[name]
        require(start>=M and not start%M and size>0 and not size%4096 and start+size<=SUPER,
                "invalid virtual extent")
        rows+=pack("<36sIIII",(name+"_"+slot).encode(),1,i,1,1)
        extents+=pack("<QIQI",size//512,0,start//512,0)
    groups=pack("<36sIQ",b"default",0,0)+pack("<36sIQ",b"qti_dynamic_partitions_"+slot.encode(),0,SUPER-4*M)
    device=pack("<QIIQ36sI",2048,M,0,SUPER,b"super",0)
    return bytes(metadata([rows,extents,groups,device],[len(DYNAMIC),len(DYNAMIC),2,1])).ljust(TABLE,b"\0")


def plan(original,updated,budget):
    require(0<budget<SUPER and budget%M==0,"invalid budget")
    old,new={},{}
    cursor,tail=M,SUPER-budget
    for name in DYNAMIC:
        size=original[name]["size"]
        old[name]=(cursor,size)
        cursor+=(size+M-1)//M*M
        require(cursor<=SUPER-budget,"reference exceeds reserved area")
        if name in SHARED:
            require(original[name]==updated[name],"unverified shared partition")
            new[name]=old[name]
        else:
            size=updated[name]["size"]
            new[name]=(tail,size)
            tail+=(size+M-1)//M*M
    a,b=table(header("a",new)),table(header("b",old))
    require(shared_ranges(a,b)=={n+"_a":original[n]["size"] for n in SHARED},"unexpected sharing")
    return old,new,tail-(SUPER-budget)


def manifest(path):
    with zipfile.ZipFile(path) as z,z.open("payload.bin") as f:
        return payload.targets(payload.header(f)[0][24:])


def populate(f,path,regions,names):
    with zipfile.ZipFile(path) as z,z.open("payload.bin") as stream:
        meta,_=payload.header(stream)
        for name,part in payload.parts(meta[24:]):
            if name not in names:
                continue
            offset,size=regions[name]
            f.seek(offset)
            for op,length in payload.operations(part):
                stream.seek(len(meta)+payload.SIG+op[2])
                f.write(payload.decode(op[1],payload.read_blob(stream,op),length))
            require(f.tell()==offset+size,"partition length")


def verify(f,slot,parts):
    pos=12288+(slot=="b")*TABLE
    primary=read(f,pos,TABLE)
    require(primary==read(f,pos+3*TABLE,TABLE),"mirror mismatch")
    ranges=table(primary)
    for name in DYNAMIC:
        require(matches(f,ranges[name+"_"+slot],parts[name]),"readback failed: "+name)


def run():
    from recovery_check import read_partition
    from snapshot_boot import _boot
    stock,rom=Path("/stock.zip"),Path("/input/rom.zip")
    orig,parts=manifest(stock),manifest(rom)
    budget=900*M
    old,new,required=plan(orig,parts,budget)
    boot=read_partition(rom,"boot",parts["boot"]["size"])
    expected=json.loads(Path("/record/receipt.json").read_text())["partitions"]["boot"]
    require(expected==parts["boot"],"boot mismatch")
    with NamedTemporaryFile(dir="media",prefix="private-") as f:
        f.truncate(SUPER)
        f.write(baseline()[:M])
        b=header("b",old)
        for i in range(6):
            f.seek(12288+i*TABLE)
            f.write(b)
        populate(f,stock,old,DYNAMIC)
        verify(f,"b",orig)
        populate(f,rom,new,SYSTEM)
        for name in DYNAMIC:
            require(matches(f,[new[name]],parts[name]),"refusing publication after bad copy")
        a=header("a",new)
        for i in (3,0):
            f.seek(12288+i*TABLE)
            f.write(a)
        verify(f,"a",parts)
        f.flush()
        result=_boot(boot,bytes.fromhex(parts["system"]["sha256"]),0,True,private=Path(f.name).resolve())
        verify(f,"b",orig)
        for i in (1,4):
            require(read(f,12288+i*TABLE,TABLE)==b,"B metadata changed")
        for i in (3,0):
            f.seek(12288+i*TABLE)
            f.write(b)
        require(all(read(f,12288+i*TABLE,TABLE)==b for i in range(6)),"restore mismatch")
    return dict(virtual_only=True,transport=json.loads(Path("/transport.json").read_text()),
                simulated_headers_restored=True,boot=result,private_bytes=required,budget_bytes=budget,
                shared_read_only=sorted(SHARED),private_targets=sorted(SYSTEM),
                a_verified=7,b_verified_before_and_after=7,b_mirrors_unchanged=True,
                recovery_install=False,slot_switch_verified=False,safe_to_flash=False)


if __name__=="__main__":
    print(json.dumps(run(),indent=2))
