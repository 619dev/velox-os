# SPDX-License-Identifier: AGPL-3.0-only
"""Package-pinned Recovery installer for the QEMU-only compact staging test."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
from tempfile import NamedTemporaryFile
import zipfile

import payload
from compact_lab import SHARED, header, plan, populate, manifest
from controller.ramdisk_scope import entries
from images import digest, require
from storage_lab import DISK, create
from storage_layout import DYNAMIC, SUPER, M, TABLE, baseline, layout, gpt
from storage_check import matches, read, table

ROM=Path("/input/rom.zip")
STOCK=Path("/stock.zip")


def geometry(stock,parts):
    old,new,amount=plan(stock,parts,900*M)
    require(amount==156*M and len(parts)==40,"wrong compact targets")
    initial=bytearray(baseline()[:M])
    for slot in range(6):
        start=12288+slot*TABLE
        initial[start:start+TABLE]=header("b",old)
    final=initial.copy()
    for slot in (0,3):
        start=12288+slot*TABLE
        final[start:start+TABLE]=header("a",new)
    return old,new,initial,final


def cbytes(data):
    return "{"+",".join(map(str,data))+"}"


def compile_plan():
    stock,parts=manifest(STOCK),manifest(ROM)
    old,new,initial,final=geometry(stock,parts)
    volumes=layout(parts)
    require(len(volumes)==69,"virtual disk layout")
    lines=[f"static const long long zip_bytes={ROM.stat().st_size};"]
    lp=final[12288:12288+TABLE]
    for key,value in dict(zip_hash=bytes.fromhex(digest(ROM)),prefix_hash=sha256(initial).digest(),
                          final_hash=sha256(final).digest(),lp=lp,lp_hash=sha256(lp).digest()).items():
        lines.append(f"static const unsigned char {key}[]={cbytes(value)};")
    ops,targets,shared=[],[],[]
    with zipfile.ZipFile(ROM) as z,z.open("payload.bin") as f:
        info=z.getinfo("payload.bin")
        require(info.header_offset==0 and not info.extra and info.compress_type==0,"payload placement")
        meta,_=payload.header(f)
        offset=30+len(info.filename)+len(meta)+payload.SIG
        for name,part in payload.parts(meta[24:]):
            size=parts[name]["size"]
            pin=cbytes(bytes.fromhex(parts[name]["sha256"]))
            if name in SHARED:
                shared.append(f"{{3,{old[name][0]},{size},{SUPER},0,0,{pin}}}")
                continue
            if name in DYNAMIC:
                index,pos,device=3,new[name][0],SUPER
            else:
                index=list(volumes).index(name+"_a")+1
                pos,device=0,volumes[name+"_a"][1]
                require(index%2==0 and index>=4,"non-A destination")
            first=len(ops)
            for op,length in payload.operations(part):
                require(op[1] in (0,8) and len(op[8])==32,"build with --compact-codecs")
                ops.append(f"{{{offset+op[2]},{op[3]},{length},{op[1]},{cbytes(op[8])}}}")
            targets.append(f"{{{index},{pos},{size},{device},{first},{len(ops)-first},{pin}}}")
    require(len(targets)==36 and len(shared)==4,"incomplete plan")
    for key,rows in (("ops",ops),("targets",targets),("shared",shared)):
        lines.append("static const struct "+("op" if key=="ops" else "target")+" "+key+"[]={\n"+",\n".join(rows)+"};")
    Path("compact_plan.h").write_text("\n".join(lines))
    subprocess.run(["bash","/recipe/compact-cc"],check=True)
    return old,initial,volumes


def prepare():
    old,initial,volumes=compile_plan()
    create()
    base=volumes["super"][0]
    with DISK.open("r+b") as f:
        f.seek(base)
        f.write(initial)
        populate(f,STOCK,{k:(base+x,n) for k,(x,n) in old.items()},DYNAMIC)
        stock=manifest(STOCK)
        for name,(x,n) in old.items():
            require(matches(f,[(base+x,n)],stock[name]),"reference B readback")


def check_pair(program, files, stock_updater):
    from target.route_candidate import EXTRA
    certs, updater = EXTRA
    require(b'androidboot.slot_suffix = "_a"\n' in program and
            b'androidboot.slot_suffix = "_b"\n' not in program, "expected A entry")
    for name in (certs, updater):
        require(b"/" + name + b"\0" in program and
                sha256(files[name]).digest() in program, "unpaired Recovery")
    require(files[updater] == stock_updater, "unexpected packaged installer")


def check_package_pair(stock):
    """Check the real A route before substituting any virtual test component."""
    from recovery_check import read_partition, OUT, NAME, RECOVERY
    from recovery_image import ramdisk
    image = read_partition(OUT / NAME, "recovery", 100*M)
    require(image == (OUT / RECOVERY).read_bytes(), "Recovery differs from ZIP")
    program = dict(entries(ramdisk(read_partition(OUT / NAME, "init_boot", 8*M))))[b"init"]
    original = dict(entries(ramdisk(stock.read_bytes())))
    check_pair(program, dict(entries(ramdisk(image))), original[b"system/bin/update_engine_sideload"])


def inject(raw):
    name=b"system/bin/update_engine_sideload"
    files=dict(entries(raw))
    original=files[name]
    binary=Path("compact-install").read_bytes()
    require(len(binary)<=len(original) and raw.count(original)==1,"unexpected installer size")
    files[name]=binary.ljust(len(original),b"\0")
    updated=raw.replace(original,files[name])
    require(dict(entries(updated))==files,"unexpected fixture edits")
    return updated


def outcome(text,size):
    replies=re.findall(r"VXUSB (done|rejected) requests=(\d+) unique=(\d+)",text)
    total=(size+65535)//65536
    usb=(len(replies)==1 and replies[0][0]=="done" and int(replies[0][2])==total
         and total<=int(replies[0][1])<=131072 and "VXUSB error" not in text)
    states=re.findall(r"VXBCB state=(\d+)",text)
    cleared=states==["1","0","3","0"]
    stages=re.findall(r"VXCOMPACT ([^\r\n]+)",text)
    expected=["begin","pinned","shared"]+[f"verified {i}" for i in range(1,37)]+["published"]
    backend=stages==expected
    after=text.partition("VXBCB state=3")[2]
    sequence=["VXMENU sideload_banner",f"VXUSB open size={size}","VXCOMPACT begin","VXCOMPACT published"]
    for step in sequence:
        _,sep,after=after.partition(step)
        if not sep or text.count(step)!=1:
            backend=False
            break
    failures=any(token in text for token in ("Kernel panic","VXSTORE finished failure",
                 "VXCOMPACT failed","VXUSB error","VXUSB receive=-2","VXSTORE failed",
                 "VXSTORE inactive","VXMENU cancel","VXPKG fallback","VXPKG bad_zip","VXPKG ignored"))
    require("VXPKG boot_b" in text and "VXMENU sideload_banner" in text,"missing Recovery entry")
    success="VXSTORE status_zero" in after
    return dict(virtual_only=True,usb_complete=usb,unique_blocks=total if usb else None,
                package_bytes=size,usb_reply=replies[0][0] if len(replies)==1 else None,
                usb_receive_timeout="VXUSB receive=-2" in text,
                post_install_key="VXSTORE post_install_key" in text,
                backend_verified=backend,
                package_pin_verified="VXCOMPACT pinned" in text,
                shared_verified="VXCOMPACT shared" in text,
                recovery_status_zero=success,boot_message_cleared=cleared,
                recovery_complete=usb and backend and cleared and success and "VXUSB done" in after and not failures,
                failure_seen=failures,slot_switch_verified=False,safe_to_flash=False)


def report(text):
    from snapshot_boot import boot_private
    stock,parts=manifest(STOCK),manifest(ROM)
    volumes=layout(parts)
    old,new,_,final=geometry(stock,parts)
    base=volumes["super"][0]
    result=outcome(text,ROM.stat().st_size)
    with DISK.open("rb") as disk:
        require(all(read(disk,x,len(buf))==buf for x,buf in gpt(volumes)),"GPT changed")
        for name,(x,n) in old.items():
            require(matches(disk,[(base+x,n)],stock[name]),"B dynamic changed")
        zero=bytes(M)
        for name,(x,n) in volumes.items():
            if name.endswith("_b"):
                require(all(read(disk,x+i,M)==zero for i in range(0,n,M)),"B static changed")
        result.update(gpt_unchanged=True,b_dynamic_verified=7,b_static_blank_verified=33)
        meta=read(disk,base,M)
        result["layout_published"]=meta==final
        result["recovery_complete"] &= all(result[k] for k in
            ("backend_verified","package_pin_verified","shared_verified","layout_published"))
        if meta!=final:
            result["recovery_complete"]=False
            return result
        mapping=table(meta[12288:12288+TABLE])
        for name,target in parts.items():
            spans=([(base+x,n) for x,n in mapping[name+"_a"]] if name in new
                   else [(volumes[name+"_a"][0],target["size"])])
            require(matches(disk,spans,target),"A readback "+name)
        result.update(a_verified=40,private_bytes=sum(new[n][1] for n in DYNAMIC if n not in SHARED))
        # Strip the GPT container without changing super-relative offsets.
        with NamedTemporaryFile(dir="media",prefix="private-") as shadow:
            shadow.truncate(SUPER)
            shadow.write(meta)
            for start,n in sorted(set(old.values())|set(new.values())):
                shadow.seek(start)
                for off in range(0,n,4*M):
                    shadow.write(read(disk,base+start+off,min(n-off,4*M)))
            result["boot"]=boot_private(disk,shadow,parts)
    return result
