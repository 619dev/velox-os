# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only capacity estimate. Never export raw LP metadata or device identifiers."""
import base64
from hashlib import sha256
import json
import shlex
from struct import unpack_from
import zipfile

from images import OUT, require
from device import adb, usb_shell
from initrd_range import check_identity
from storage_layout import M, TABLE, SUPER, DYNAMIC
from storage_check import table
from rom import NAME
import payload

IDENTITY = """
set -eu
p=$(readlink -f /dev/block/by-name/super)
[ -b "$p" ] && [ "$(blockdev --getsize64 "$p")" = 17179869184 ] || exit 2
case "$p" in /dev/block/sda[0-9]|/dev/block/sda[0-9][0-9]) ;; *) exit 3;; esac
grep -qx PARTNAME=super "/sys/class/block/${p##*/}/uevent" || exit 4
"""


def capacity(data,parts):
    geo=data[4096:4148]
    require(len(geo)==52 and geo==data[8192:8244] and
            unpack_from("<II",geo)==(0x616c4467,52) and
            sha256(geo[:8]+bytes(32)+geo[40:]).digest()==geo[8:40] and
            unpack_from("<III",geo,40)==(TABLE,3,4096),"unexpected LP geometry")
    require(len(data)==12288+6*TABLE,"wrong LP length")
    views=[]
    for i in range(3):
        pos=12288+i*TABLE
        block=data[pos:pos+TABLE]
        require(block==data[pos+3*TABLE:pos+4*TABLE],"LP mirror mismatch")
        if i!=1 and not any(block):
            views.append({})
            continue
        views.append(table(block))
    require(views[1].get("system_b"),"missing active B system")
    for view in views:
        prev=M
        for start,size in sorted(span for spans in view.values() for span in spans):
            require(start>=prev,"overlapping extents within LP table")
            prev=start+size
    occupied=0
    end=M
    for start,size in sorted(span for v in views for spans in v.values() for span in spans):
        occupied+=max(0,start+size-max(start,end))
        end=max(end,start+size)
    required=sum((parts[name]["size"]+M-1)//M*M for name in DYNAMIC)
    tail=SUPER-((end+M-1)//M*M)
    return dict(super_bytes=SUPER,logical_tables=sum(bool(v) for v in views),
                empty_mirrors=sum(not v for v in views),mirrors_match=True,
                active_b_bytes=sum(n for spans in views[1].values() for _,n in spans),
                occupied_union_bytes=occupied,aligned_tail_bytes=tail,
                aligned_private_bytes=required,tail_fits_private_copy=tail>=required,
                includes_new_cow_space=False,safe_to_flash=False)


def observe(run=adb):
    shell=usb_shell(run)
    check_identity(shell)
    cmd=IDENTITY+'dd if="$p" bs=4096 count=99 2>/dev/null | base64'
    raw=base64.b64decode("".join(shell("su -c "+shlex.quote(cmd)).split()),validate=True)
    check_identity(shell)
    with zipfile.ZipFile(OUT/NAME) as z,z.open("payload.bin") as stream:
        parts=payload.targets(payload.header(stream)[0][24:])
    return capacity(raw,parts)


if __name__=="__main__":
    print(json.dumps(observe(),indent=2))
