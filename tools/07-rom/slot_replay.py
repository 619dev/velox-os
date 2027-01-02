# SPDX-License-Identifier: AGPL-3.0-only
"""Independent full-update replay into an exclusive, disposable GPT file."""
from concurrent.futures import ThreadPoolExecutor
from collections import deque
from pathlib import Path
from struct import pack
import json
import subprocess
import tempfile
import zipfile

import payload
from images import OUT, ROOT, digest, require
from storage_layout import DYNAMIC, M, SUPER, TABLE, baseline, gpt, layout, metadata
from sideload_lab import NAME, run_sdk, expected_bundle, verify_regions


def plan(parts):
    require(len(parts)==40 and set(DYNAMIC)<=parts.keys(), "partition set")
    volumes=layout(parts)
    dest={k:volumes[k+"_a"][0] for k in parts if k not in DYNAMIC}
    start=volumes["super"][0]
    pos=(1+len(DYNAMIC))*M
    rows, extents=bytearray(), bytearray()
    order=["system"]+sorted(set(DYNAMIC)-{"system"})
    for i,name in enumerate(order):
        length=parts[name]["size"]
        require(length>0 and length%4096==0 and pos+length<=SUPER, "dynamic bounds")
        dest[name]=start+pos
        rows+=pack("<36sIIII",(name+"_a").encode(),1,i,1,1)
        extents+=pack("<QIQI",length//512,0,pos//512,0)
        pos=(pos+length+M-1)//M*M
    groups=pack("<36sIQ",b"default",0,0)+pack("<36sIQ",b"qti_dynamic_partitions_a",0,SUPER-8*M)
    device=pack("<QIIQ36sI",2048,M,0,SUPER,b"super",0)
    header=metadata([rows,extents,groups,device],[len(order),len(order),2,1])
    require(len(header)<=TABLE, "LP size")
    return volumes,dest,header.ljust(TABLE,b"\0")


def region(f,off,size):
    f.seek(off)
    h=payload.sha()
    while size:
        chunk=f.read(min(size,4*M))
        require(chunk,"short readback")
        h.update(chunk)
        size-=len(chunk)
    return h.digest()


def replay(package, disk):
    with zipfile.ZipFile(package) as z, z.open("payload.bin") as src, disk.open("x+b") as f:
        meta,values=payload.header(src)
        parts=payload.targets(meta[24:])
        volumes,dest,header=plan(parts)
        start=volumes["super"][0]
        for off,data in gpt(volumes):
            f.seek(off)
            f.write(data)
        f.seek(start)
        f.write(baseline())
        keep=[(o,n) for name,(o,n) in volumes.items() if name.endswith("_b")]
        keep += [(start+M,7*M)]+[(start+12288+i*TABLE,TABLE) for i in (1,4)]
        pins=[region(f,o,n) for o,n in keep]
        src.read(payload.SIG)
        cursor=count=0
        with ThreadPoolExecutor(4) as pool:
            for name,part in payload.parts(meta[24:]):
                f.seek(dest[name])
                pending=deque()
                for op,size in payload.operations(part):
                    require(op[2]==cursor,"payload discontinuity")
                    blob=payload.read_blob(src,op)
                    cursor+=len(blob)
                    count+=1
                    pending.append(pool.submit(payload.decode,op[1],blob,size))
                    if len(pending)>=6:
                        f.write(pending.popleft().result())
                for job in pending:
                    f.write(job.result())
                require(f.tell()==dest[name]+parts[name]["size"], "partition length")
        require(cursor==values[4], "payload extent")
        for name,off in dest.items():
            require(region(f,off,parts[name]["size"]).hex()==parts[name]["sha256"], "A readback "+name)
        for i in (3,0):
            f.seek(start+12288+i*TABLE)
            f.write(header)
        require([region(f,o,n) for o,n in keep]==pins,"B slot changed")
        for off,data in gpt(volumes):
            f.seek(off)
            require(f.read(len(data))==data,"GPT changed")
        return dict(operations=count,verified_targets=len(dest),b_static=len(keep)-3,
                    b_dynamic=len(DYNAMIC),b_mirrors_match=True,gpt_match=True)


def main(original):
    expected_bundle(original)
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        folder=Path(tmp)
        package=folder/"received.zip"
        disk=folder/"replay.img"
        result=run_sdk(OUT/NAME,package)
        require(digest(package)==digest(OUT/NAME) and
                all(verify_regions(package,(OUT/"keys/ota.crt").read_bytes()).values()),"ROM mismatch")
        result.update(replay(package,disk))
        subprocess.run([ROOT/"tools/07-rom/system-lab",original.parent/"boot.img",disk],check=True)
        print(json.dumps(dict(result, sdk_loopback=True, replay_boot_session=True,
                              recovery_install=False, android_snapshots=False, physical_device=False),indent=2))


if __name__=="__main__":
    import sys
    main(Path(sys.argv[1]))
