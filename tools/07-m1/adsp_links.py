# SPDX-License-Identifier: AGPL-3.0-only
"""Count only known ADSP bindings and running firmware matches on the reference OS."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from target.adsp_route import ADSP, EDGE, LOADER, PMIC

LINKS = {
    "adsp": ("qcom_q6v5_pas", ADSP, "platform"),
    "loader": ("adsp_loader_dlkm", LOADER, "platform"),
    "channel": ("pmic_glink", EDGE+"/qcom,pmic_glink_rpmsg", "rpmsg"),
    "pmic": ("pmic_glink", PMIC, "platform"),
    "ucsi": ("ucsi_glink", PMIC+"/qcom,ucsi", "platform"),
}
PROBE = r"""set -e
check() {
    found=0
    count=0
    running=0
    firmware=0
    for link in "/sys/module/$1/drivers/$3:"*; do
        [ -L "$link" ] || continue
        driver=$(readlink -f "$link") || continue
        [ "$(readlink -f "$driver/module")" = "/sys/module/$1" ] || continue
        for dev in "$driver/"*; do
            [ -L "$dev" ] && [ -L "$dev/of_node" ] || continue
            [ "$(readlink -f "$dev/of_node")" = "/sys/firmware/devicetree/base$2" ] || continue
            [ "$(readlink -f "$dev/driver")" = "$driver" ] || continue
            found=$((found+1))
            [ "$1" = qcom_q6v5_pas ] || continue
            for proc in "$dev/remoteproc/"remoteproc*; do
                [ -d "$proc" ] || continue
                [ "$(readlink -f "/sys/class/remoteproc/${proc##*/}")" = "$(readlink -f "$proc")" ] || continue
                count=$((count+1))
                [ "$(cat "$proc/state")" = running ] && running=$((running+1))
                [ "$(cat "$proc/firmware")" = adsp.mdt ] && firmware=$((firmware+1))
            done
        done
    done
    echo "$found $count $running $firmware"
}
"""


def probe():
    return PROBE+"".join(shlex.join(["check", *args])+"\n" for args in LINKS.values())


def analyze(raw):
    lines = raw.splitlines()
    require(len(lines) == len(LINKS), "unexpected binding count")
    bindings = {}
    for key, line in zip(LINKS, lines):
        require(re.fullmatch(r"[0-9]{1,3}( [0-9]{1,3}){3}", line), "unexpected binding row")
        found, count, running, firmware = map(int, line.split())
        bindings[key] = found
        require(max(running, firmware) <= count and (not count or (key == "adsp" and found)),
                "inconsistent ADSP counts")
        if key == "adsp":
            state = dict(processors=count, running=running, firmware_matches=firmware)
    return dict(system="crDroid", bindings=bindings, **state,
                route_matches=all(n == 1 for n in (*bindings.values(), *state.values())),
                native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c "+shlex.quote(probe())))
    check_identity(shell)
    return result


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
