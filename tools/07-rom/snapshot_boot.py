# SPDX-License-Identifier: AGPL-3.0-only
"""Boot verified boot_a and the system_a snapshot view in a fresh virtual guest."""
from hashlib import sha256
from pathlib import Path
import json
import subprocess
import tempfile

from images import require, word
from lp_lab import super_image
from ram.package import archive
from storage_check import effective_spans, kernel_cow, read, table
from storage_layout import TABLE, layout
from storage_lab import DISK, targets
from target.fixture import COMMAND


def read_view(disk, parts):
    volumes=layout(parts)
    offset=volumes["super"][0]+12288
    primary=read(disk,offset,TABLE)
    require(primary==read(disk,offset+3*TABLE,TABLE),"A metadata changed")
    partitions=table(primary)

    def ranges(name):
        return [(volumes["super"][0]+p,n) for p,n in partitions[name]]

    base=ranges("system_a")
    cow=ranges("system_a-cow")
    mapping=kernel_cow(disk,cow)
    require(mapping and sum(n for _,n in base)==parts["system"]["size"]==132<<20,
            "missing system snapshot")
    chunk=int.from_bytes(read(disk,cow[0][0]+12,4),"little")*512
    spans=effective_spans(base,cow,chunk,mapping)
    data=b"".join(read(disk,pos,n) for pos,n in spans)
    require(sha256(data).hexdigest()==parts["system"]["sha256"],"incomplete system snapshot")
    boot=read(disk,volumes["boot_a"][0],parts["boot"]["size"])
    expected=json.loads(Path("/record/receipt.json").read_text())["partitions"]["boot"]["sha256"]
    require(sha256(boot).hexdigest()==parts["boot"]["sha256"]==expected,"unexpected boot_a")
    require(chunk==4096 and sum(n for _,n in cow)<=256<<20, "unsupported boot snapshot")
    origin=b"".join(read(disk,pos,n) for pos,n in base)
    store=b"".join(read(disk,pos,n) for pos,n in cow)
    require(origin!=data,"snapshot control must differ")
    return boot,origin,store,sha256(data).digest(),len(mapping)


def run(*,desktop=False):
    parts=targets()
    with DISK.open("rb") as disk:
        inputs=read_view(disk,parts)
    return boot_snapshot(*inputs,desktop=desktop)


def boot_snapshot(boot,system,store,digest,count, *, desktop=False):
    require(store and count,"missing snapshot input")
    return _boot(boot,digest,count,desktop,system=system,store=store)


def boot_private(source,shadow,parts):
    offset=layout(parts)["boot_a"][0]
    boot=read(source,offset,parts["boot"]["size"])
    pin=json.loads(Path("/record/receipt.json").read_text())["partitions"]["boot"]["sha256"]
    require(sha256(boot).hexdigest()==parts["boot"]["sha256"]==pin,"unexpected boot_a")
    shadow.flush()
    path=Path(shadow.name).resolve()
    require(path.parent==Path("media").resolve() and path.name.startswith("private-") and
            path.is_file() and path.stat().st_size==16<<30,"unexpected virtual super")
    return _boot(boot,bytes.fromhex(parts["system"]["sha256"]),0,True,private=path)


def _boot(boot,digest,count,desktop,*,system=None,store=None,private=None):
    # Use an isolated directory so no active Recovery guest inputs are replaced.
    with tempfile.TemporaryDirectory(dir="/tmp") as temp:
        work=Path(temp)
        (work/"kernel").write_bytes(boot[4096:4096+word(boot,8)])
        (work/"system_digest.inc").write_text(",".join(map(str,digest)))
        subprocess.run(["gcc",*(["-DVX_PRIVATE_SUPER"] if private else []),*(["-DVX_DESKTOP"] if desktop else []),"-I.","-Wall","-Wextra","-Werror","-static","-Os","-s",
                        "/project/platform/oneplus12/ram/system_lab.c","-o","init","-lcrypto"],
                       cwd=work,check=True)
        drive=[]
        if private:
            files={"lib/"+name:Path(name).read_bytes() for name in ("virtio_mmio.ko","virtio_blk.ko")}
            drive=["-drive",f"file={private},format=raw,if=none,id=super,readonly=on",
                   "-device","virtio-blk-device,drive=super"]
            marker="VXROOT private super read-only"
        else:
            files={"lib/system.img":super_image(system,updated=True,preserve_base=True),"lib/system.cow":store}
            marker="VXROOT kernel snapshot active"
        if desktop:
            files["lib/portrait.ko"]=Path("portrait.ko").read_bytes()
        (work/"ram").write_bytes(archive((work/"init").read_bytes(),reader_files=files))
        del files
        del system,boot
        result=subprocess.run(COMMAND+drive+["-kernel","kernel","-initrd","ram","-serial","stdio",
                                       "-append","console=ttyAMA0 ro panic=1"],cwd=work,timeout=240,
                              stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True)
        text=result.stdout.decode(errors="replace")
        require("VXROOT failure" not in text and "Kernel panic" not in text and
                all(marker in text for marker in (marker,"VXROOT read-only system","event=session_ready",
                    "OK state=locked generation=0 pid=0 retry=false","VXROOT session verified",
                    "Power down")), "snapshot session failed")
        if desktop:
            require("event=unlocked generation=1" in text and "desktop keyboard focus acquired" in text and
                    "M3 protected output 720x1440" in text and "VXROOT desktop alive" in text and
                    "desktop page=Home" in text.partition("desktop page=Locked")[2],"missing desktop")
    return dict(boot_a_matched=True,system_a_matched=True,system_exception_count=count,
                private_super=bool(private),kernel_dm_snapshot=not private,ram_copy=not private,synthetic_lp=True,session_ready=True,packaged_init_boot=False,
                desktop_verified=desktop,physical_device=False)


if __name__=="__main__":
    print(json.dumps(run(),indent=2))
