# SPDX-License-Identifier: AGPL-3.0-only
"""Read only the three expected bindings and ADSP class attributes on crDroid."""
import json
import re
import shlex

from adsp_links import LINKS
from device import adb, require, usb_shell
from initrd_range import check_identity

DRIVERS = {"adsp": "qcom_q6v5_pas", "loader": "adsp-loader", "channel": "pmic_glink_rpmsg"}
FIELDS = (*DRIVERS, "processors", "reverse", "subsystem", "running", "firmware", "still_running")
SCRIPT = r"""set -e
match() {
    driver=/sys/bus/$3/drivers/$4
    count=0
    if [ "$(readlink -f "$driver/module")" = "/sys/module/$1" ]; then
        for d in "$driver"/*; do
            [ -L "$d" ] && [ -L "$d/of_node" ] || continue
            [ "$(readlink -f "$d/of_node")" = "/sys/firmware/devicetree/base$2" ] || continue
            [ "$(readlink -f "$d/driver")" = "$driver" ] || continue
            count=$((count+1))
            if [ "$1" = qcom_q6v5_pas ]; then parent=$(readlink -f "$d"); fi
        done
    fi
    echo "$count"
}
parent=
"""
CLASS = r"""
exact() {
    actual=$(cat "$1" && printf '.') || return 1
    [ "$actual" = "$2
." ]
}
n=0 back=0 sub=0 run=0 fw=0 again=0
for p in /sys/class/remoteproc/remoteproc*; do
    [ -n "$parent" ] && [ -d "$p" ] || continue
    [ "$(readlink -f "$p/device")" = "$parent" ] || continue
    n=$((n+1))
    [ "$(readlink -f "$parent/remoteproc/${p##*/}")" = "$(readlink -f "$p")" ] && back=$((back+1))
    [ "$(readlink -f "$p/subsystem")" = /sys/class/remoteproc ] && sub=$((sub+1))
    exact "$p/state" running && run=$((run+1))
    exact "$p/firmware" adsp.mdt && fw=$((fw+1))
    exact "$p/state" running && again=$((again+1))
done
printf '%s\n' "$n" "$back" "$sub" "$run" "$fw" "$again"
"""


def probe():
    return SCRIPT + "".join(shlex.join(["match", *LINKS[k], driver])+"\n"
                            for k, driver in DRIVERS.items()) + CLASS


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == len(FIELDS) and all(re.fullmatch("[0-9]{1,3}", r) for r in rows),
            "invalid channel count")
    counts = dict(zip(FIELDS, map(int, rows)))
    require(all(counts[k] <= counts["processors"] for k in FIELDS[4:]) and
            (counts["adsp"] or not counts["processors"]), "inconsistent channel counts")
    return dict(system="crDroid", counts=counts, all_unique=all(v == 1 for v in counts.values()),
                native_boot_verified=False, velox_usb_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c "+shlex.quote(probe())))
    check_identity(shell)
    return result


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
