# SPDX-License-Identifier: AGPL-3.0-only
"""One authorized read-only comparison. Only aggregate counts leave the phone."""
import json
import re
import shlex

from boot_storage import CONTROLLER, ROOT
from device import adb, require, usb_shell
from rehearse import record
from vendor_buffer import PREFIX, UFS_BLOCK

PART = "/dev/block/by-name/oplusreserve1"


def comparison(path, size):
    require(re.fullmatch(r"/dev/block/sd[a-z]+[1-9][0-9]*", path) and size in (512, 4096),
            "unexpected partition geometry")
    expected = " ".join(map(str, PREFIX))
    return (f"set -o pipefail; test -b {path} && test \"$(readlink -f {PART})\" = {path} && "
            f"dd if={path} bs=1 skip={UFS_BLOCK*size} count=26 2>/dev/null | od -An -v -tu1 | "
            f"awk 'BEGIN {{split(\"{expected}\",p); n=0; d=0}} "
            "{for(i=1;i<=NF;i++){if($i !~ /^[0-9]+$/ || $i>255) bad=1; "
            "n++; if($i!=p[n]) d++}} END {if(bad || n!=26) exit 1; print d}'")


def observe(run=adb):
    shell = usb_shell(run)

    def root(cmd):
        return shell("su -c " + shlex.quote(cmd))

    def check():
        for key, value in {"ro.product.model": "PJD110", "ro.boot.slot_suffix": "_b",
                           "ro.boot.bootdevice": CONTROLLER, "sys.boot_completed": "1",
                           "ro.build.fingerprint": record("receipt")["build"]}.items():
            require(shell("getprop", key) == value, "different " + key)
        require(root("id -u") == "0", "temporary Shell permission unavailable")
        path = root("readlink -f " + PART)
        m = re.fullmatch(r"/dev/block/((sd[a-z]+)[1-9][0-9]*)", path)
        require(m, "unexpected partition")
        node, disk = m.groups()
        target = root("readlink -f /sys/class/block/" + node)
        require(re.fullmatch(re.escape(ROOT) + r"/host([0-9]+)/target\1:0:0/\1:0:0:[0-7]/block/"
                             + disk + "/" + node, target), "different UFS controller")
        require(root("grep -x PARTNAME=oplusreserve1 /sys/class/block/" + node + "/uevent")
                == "PARTNAME=oplusreserve1", "different partition name")
        size = int(root("blockdev --getss " + path))
        capacity = int(root("blockdev --getsize64 " + path))
        require(size in (512, 4096) and capacity >= (UFS_BLOCK+1)*size and not capacity % size,
                "unexpected geometry")
        return path, target, size, capacity

    before = check()
    raw = root(comparison(before[0], before[2]))
    require(re.fullmatch(r"[0-9]|1[0-9]|2[0-6]", raw), "invalid aggregate")
    require(before == check(), "device changed")
    return dict(compared_bytes=len(PREFIX), differing_bytes=int(raw), matches=raw == "0",
                runtime_block_selection_verified=False, actual_write_verified=False)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
