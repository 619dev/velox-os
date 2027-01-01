# SPDX-License-Identifier: AGPL-3.0-only
"""Match driverless USB suppliers to OTA regulator references without reading voltages."""
import json
import shlex

from device import adb, require
from rehearse import record
from usb_suppliers import KEYS, capture, script

CONSUMERS = dict(controller="dwc3_msm", core="dwc3", hs="phy_msm_snps_eusb2",
                 ss="phy_msm_ssusb_qmp", repeater="repeater_qti_pmic_eusb2", switch="wcd_usbss_i2c")
DRIVERS = {"rpmh_regulator": "qcom,rpmh-regulator", "gdsc_regulator": "gdsc"}


def rails(audit):
    result = {}
    for key, consumer in CONSUMERS.items():
        for prop, groups in audit["resources"][consumer].items():
            if not prop.endswith("-supply"):
                continue
            ref, = groups[prop]
            path = ref["path"]
            owner = audit["candidates"][path]
            module = owner["module"]
            require(not ref["args"] and module in DRIVERS and
                    owner["node"] == (path.rsplit("/", 1)[0] if owner["ancestor"] else path),
                    "unexpected regulator provider")
            result[key + "|" + prop] = (path, owner["node"], module)
    require(len(result) == 9 and len(set(result.values())) == 7, "unexpected USB rails")
    return result


def describe(expected):
    checks = []
    for label, (path, parent, module) in expected.items():
        key, prop = label.split("|")
        checks.append(shlex.join(["match", key, prop, path, parent, DRIVERS[module], module]))
    return r"""
match() {
    [ "$consumer" = "$1" ] && [ "$node" = "/sys/firmware/devicetree/base$3" ] || return 0
    [ "$provider" = "/sys/firmware/devicetree/base$4" ] || exit 2
    [ "$driver_path" = "/sys/bus/platform/drivers/$5" ] || exit 3
    [ "$owner" = "/sys/module/$6" ] || exit 4
    matched_links=$((matched_links+1))
    echo "$1|$2"
}
describe() {
    [ ! -L "$2/driver" ] || return 0
    [ "$(readlink -f "$2/subsystem")" = /sys/class/regulator ] || exit 5
    matched_links=0
    consumer=$1
    node=$(readlink -f "$2/of_node")
    provider=$(readlink -f "$2/device/of_node")
    driver_path=$(readlink -f "$2/device/driver")
    owner=$(readlink -f "$2/device/driver/module")
""" + "\n".join(checks) + '\n[ "$matched_links" = 1 ] || exit 6\n}\n'


def analyze(raw, expected, baseline):
    rows = iter(raw.splitlines())
    matched = {}
    for key in KEYS:
        count = len(baseline["direct_suppliers"][key])
        for row in rows:
            if row == f"{key}|end|{count}":
                break
            require(row.startswith(key + "|") and row in expected and row not in matched,
                    "unexpected regulator link")
            matched[row] = expected[row][2]
        else:
            raise ValueError("missing supplier summary")
    require(next(rows, None) is None and matched.keys() == expected.keys(), "incomplete rail match")
    return dict(verified=dict(sorted(matched.items())), system="crDroid", native_boot_verified=False)


def observe(run=adb):
    expected = rails(record("usb-resources"))
    raw = capture(run, script(describe(expected)))
    return analyze(raw, expected, record("usb-suppliers"))


def rail_header(audit, report):
    expected = rails(audit)
    require(report["system"] == "crDroid" and report["verified"] ==
            {label: values[2] for label, values in expected.items()}, "rail evidence mismatch")
    lines = ['static const struct rail_check usb_rails[] = {']
    for path, parent, module in sorted(set(expected.values())):
        base = "/sys/firmware/devicetree/base"
        values = (base + path, base + parent, "/sys/bus/platform/drivers/" + DRIVERS[module],
                  "/sys/module/" + module)
        lines.append("    {" + ", ".join(map(json.dumps, values)) + "},")
    return "\n".join(lines + ["};", ""])


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
