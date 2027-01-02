# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable GPT media for virtual Recovery. No physical block device inputs."""
from pathlib import Path
import re
import subprocess
import zipfile

import payload
from device import require
from storage_layout import DYNAMIC, M, baseline, gpt, layout

DISK = Path("media/guest.img")


def targets():
    with zipfile.ZipFile("/input/rom.zip") as z, z.open("payload.bin") as f:
        header, _ = payload.header(f)
        return payload.targets(header[24:])


def create():
    volumes=layout(targets())
    with DISK.open("xb") as f:
        for off,data in gpt(volumes):
            f.seek(off)
            f.write(data)
        f.seek(volumes["super"][0])
        f.write(baseline())
    subprocess.run(["mkfs.ext4","-q","-F","-b","4096","-E",f"offset={M}",
                    "-O","^has_journal","-d","/input",DISK,"2100M"],
                   check=True,stdout=subprocess.DEVNULL)


def setup():
    volumes=layout(targets())
    lines=["wait /dev/block/ram15 5", "insmod /virtio_mmio.ko","insmod /virtio_blk.ko",
           "wait /dev/block/vda3 8","mkdir /tmp/ota 0755 root root",
           "mount ext4 /dev/block/vda1 /tmp/ota ro nosuid nodev noexec",
           "mkdir /dev/block/by-name 0755 root root"]
    for i,name in enumerate(volumes,1):
        for prefix in ("by-name","bootdevice/by-name"):
            lines.append(f"symlink /dev/block/vda{i} /dev/block/{prefix}/{name}")
    return "".join("    "+s+"\n" for s in lines).encode()


def classify(text, disk, size):
    local = "VXPKG local_fuse" in text
    require("VXSTORE mounted" in text and "VXPKG boot_b" in text and
            "VXPKG engine" in text and "VXPKG full" in text, "virtual update not started")
    require("VXPKG target_b" not in text and "VXPKG fallback" not in text and
            "VXPKG metadata_missing" not in text, "unsafe storage path")
    if not local:
        require("VXMENU sideload_banner" in text and f"VXUSB open size={size}" in text,
                "missing virtual sideload")
    replies=re.findall(r"VXUSB (done|rejected) requests=(\d+) unique=(\d+)",text)
    acks=re.findall(r"VXUSB ack requests=\d+ unique=(\d+)",text)
    errors=re.findall(r"VXUSB error=(\d+)",text)
    blocks=int(replies[-1][2]) if replies else int(acks[-1]) if acks else 0
    complete=(not local and len(replies)==1 and replies[0][0]=="done" and
              blocks==(size+65535)//65536 and blocks<=int(replies[0][1])<=131072)
    failure=any(m in text for m in ("Kernel panic","VXPKG stopped","VXSTORE finished failure",
                "VXPKG mandatory","VXPKG bad_metadata",
                "VXPKG payload_skipped","VXPKG no_keys","VXUSB error","VXPKG bad_signature","VXPKG bad_zip","VXPKG ignored"))
    verified=disk["snapshot_verified"]==7 and disk["a_static_verified"]==33
    success=(verified and (local or complete) and not failure and
             all(item in text for item in ("VXSTORE finished success","VXSTORE downloaded",
                                            "VXSTORE verified","VXSTORE kernel_snapshots")))
    return dict(disk,package_bytes=size,expected_blocks=(size+65535)//65536,
                usb_errors=list(map(int,errors)),
                receive_codes=list(map(int,re.findall(r"VXUSB receive=(-?\d+)",text))),
                usb_requests=int(replies[0][1]) if len(replies)==1 else None,
                usb_reply=replies[0][0] if len(replies)==1 else None,
                engine_reported_success="VXSTORE finished success" in text,
                whole_zip_verification_observed=False,virtual_only=True,local_file=local,metadata_mounted=True,
                kernel_snapshots="VXSTORE kernel_snapshots" in text,
                mapped_events=text.count("VXSTORE mapped"),usb_blocks_confirmed=blocks,
                usb_complete=complete,kernel_panic="Kernel panic" in text,
                resume_verified=False,observer_expired="VXBCB done" in text,
                checkpoint_errors=text.count("VXSTORE checkpoint_failure"),
                downloaded="VXSTORE downloaded" in text,engine_verified="VXSTORE verified" in text,
                install_confirmed=success,safe_to_flash=False)


def report(text):
    from storage_check import audit_disk
    with DISK.open("rb") as f:
        disk=audit_disk(f,targets())
    result=classify(text,disk,Path("/input/rom.zip").stat().st_size)
    if disk["snapshot_verified"]==len(DYNAMIC) and disk["a_static_verified"]==33:
        import snapshot_boot
        result["snapshot_boot"]=snapshot_boot.run()
    return result
