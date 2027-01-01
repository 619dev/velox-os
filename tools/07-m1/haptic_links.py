# SPDX-License-Identifier: AGPL-3.0-only
"""Classify only the PJD110 PMIC haptic bindings and advertised force-feedback bits."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from panel_key_links import LINKS
from target.panel_gpio import BUS

PMIC = BUS+"/qcom,pm8550b@7"
HAP = PMIC+"/qcom,hv-haptics@f000"
SDAM = BUS+"/qcom,pmk8550@0/sdam@9d00"
PROVIDERS = {"qcom_spmi_pmic": PMIC, "nvmem_qcom_spmi_sdam": SDAM, "qcom_hv_haptics": HAP}

INPUT = r"""
found=0
named=0
matched=0
for dev in /sys/class/input/input*; do
    [ -L "$dev" ] && [ -L "$dev/device/of_node" ] || continue
    [ "$(readlink -f "$dev/device/of_node")" = "$node" ] || continue
    found=$((found+1))
    [ "$(cat "$dev/name")" = qcom-hv-haptics ] || continue
    named=$((named+1))
    [ "$(readlink -f "$dev/device/driver/module")" = /sys/module/qcom_hv_haptics ] || continue
    [ "$(cat "$dev/capabilities/ff")" = "120070000 0" ] || continue
    matched=$((matched+1))
done
echo "$found $named $matched"
"""


def probe():
    return "set -e\n" + LINKS + "".join(shlex.join(["provider", name, path])+"\n"
            for name, path in PROVIDERS.items()) + "node=/sys/firmware/devicetree/base" + HAP + "\n" + INPUT


def result(raw):
    rows = raw.splitlines()
    require(len(rows) == len(PROVIDERS)+1, "unexpected haptic rows")
    counts = {}
    for line, key in zip(rows, PROVIDERS):
        name, _, value = line.partition("|")
        require(name == key and re.fullmatch("[0-9]{1,3}", value), "invalid provider count")
        counts[key] = int(value)
    require(re.fullmatch(r"[0-9]{1,3}( [0-9]{1,3}){2}", rows[-1]), "unexpected input rows")
    found, named, matched = map(int, rows[-1].split())
    require(found >= named >= matched, "inconsistent device counts")
    return dict(providers=counts, inputs=found, name_matches=named, ff_profile_matches=matched,
                unique=found == matched == 1 and all(v == 1 for v in counts.values()),
                input_opened=False, vibration_tested=False, native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    report = result(shell("su -c "+shlex.quote(probe())))
    check_identity(shell)
    return report


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
