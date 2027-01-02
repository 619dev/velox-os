# SPDX-License-Identifier: AGPL-3.0-only
"""Opt-in sysfs-only UFS boot prerequisite comparison on the enrolled B phone."""
import json
import re
import shlex

from images import OUT, record, require
from device import adb, usb_shell
from initrd_range import check_identity
from recovery_check import read_partition
from rom import NAME
from ufs_plan import inspect


def query(names):
    require(names and all(re.fullmatch("[a-zA-Z0-9_-]+", n) for n in names), "bad module")
    normalized = " ".join(n.replace("-", "_") for n in names)
    return "set -eu\nplan="+shlex.quote(normalized)+r'''
[ "$(getprop ro.boot.slot_suffix)" = _b ] || exit 2
host=/sys/bus/platform/devices/1d84000.ufshc
[ "$(readlink -f "$host/driver/module")" = /sys/module/ufs_qcom ] || exit 3
block=$(readlink -f /dev/block/by-name/super)
case "$block" in /dev/block/sda[0-9]|/dev/block/sda[0-9][0-9]) ;; *) exit 4;; esac
node=/sys/class/block/${block##*/}
case "$(readlink -f "$node")" in "$(readlink -f "$host")"/*/block/sda/*) ;; *) exit 5;; esac
grep -qx PARTNAME=super "$node/uevent" || exit 6
[ "$(cat "$node/size")" = 33554432 ] || exit 7
loaded=0
for n in $plan; do
    if [ -d "/sys/module/$n" ]; then loaded=$((loaded+1)); fi
done
phy=0
for p in /sys/bus/platform/devices/*ufs*; do
    [ -L "$p/driver/module" ] || continue
    if [ "$(readlink -f "$p/driver/module")" = /sys/module/phy_qcom_ufs_qmp_v4_pineapple ]; then
        phy=$((phy+1))
    fi
done
total=0; matched=0
for dep in "$host"/supplier:*; do
    [ -L "$dep" ] || continue
    total=$((total+1))
    link=$(readlink -f "$dep/supplier/driver/module" 2>/dev/null) || continue
    case " $plan " in *" ${link##*/} "*) matched=$((matched+1));; esac
done
echo "$loaded $phy $total $matched"
'''


def observe(run=adb):
    size = record("receipt")["partitions"]["vendor_boot"]["size"]
    names = inspect(read_partition(OUT/NAME, "vendor_boot", size))["dependency_order"]
    shell = usb_shell(run)
    check_identity(shell)
    data = shell("su -c "+shlex.quote(query(names)))
    check_identity(shell)
    require(re.fullmatch(r"\d+ \d+ \d+ \d+", data), "unexpected UFS result")
    loaded, phy, suppliers, matched = map(int, data.split())
    require(loaded <= len(names) and matched <= suppliers, "invalid counters")
    return dict(host_and_super_match=True, modules_present=loaded, planned=len(names),
                phy_matches=phy, supplier_links=suppliers, direct_module_matches=matched)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
