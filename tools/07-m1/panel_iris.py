# SPDX-License-Identifier: AGPL-3.0-only
"""Classify the Iris bus, client bindings and the project read used by PID 1."""
import json
import re
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from target.panel_resources import I2C
from usb_bindings import SCRIPT

LINKS = (
    ("iris_qup", "platform", "geni_se_qup", I2C.rsplit("/", 1)[0], "-"),
    ("iris_bus", "platform", "i2c_geni", I2C, "i2c_msm_geni"),
    ("iris_22", "i2c", "pixelworks-i2c", I2C+"/pixelworks@22", "msm_drm"),
    ("iris_26", "i2c", "pw-i3c", I2C+"/pixelworks@26", "msm_drm"),
    ("iris_platform", "platform", "pxlw-iris", "/soc/pxlw,iris", "msm_drm"),
)


def header(candidates, live, binary):
    require(live["system"] == "crDroid" and live["project"] == "exact" and
            live["matches"] == {row[0]: 1 for row in LINKS}, "unverified Iris bindings")
    lines = ["static const struct link_check iris_links[] = {"]
    for key, bus, driver, path, module in LINKS:
        source = candidates[path]
        if module == "-":
            require(source.get("config") == "CONFIG_QCOM_GENI_SE" and
                    source["compatible"] == "qcom,geni-se-qup" and "module" not in source,
                    "unexpected QUP provider")
        else:
            require(source["module"] == module and source["node"] == path, "unexpected Iris provider")
        if module == "msm_drm":
            require(driver.encode()+b"\0" in binary, "missing Iris driver")
        row = [key, f"/sys/bus/{bus}/drivers/{driver}", "/sys/firmware/devicetree/base"+path,
               "" if module == "-" else "/sys/module/"+module]
        lines.append("    {" + ", ".join(map(json.dumps, row)) + "},")
    return "\n".join(lines + ["};", ""])


def probe():
    lines = [SCRIPT, r"""
project=/proc/oplusVersion/prjName
if [ ! -r "$project" ]; then echo unavailable
elif [ "$(cat "$project" && printf .)" = 22825. ]; then echo exact
else echo mismatch
fi"""]
    for row in LINKS:
        key, bus, driver, _, _ = row
        lines.append(f'if [ -d /sys/bus/{bus}/drivers/{driver} ]; then')
        lines.append(shlex.join(["inspect", *row]))
        lines.append(f'else echo "{key}|absent"; fi')
    return "\n".join(lines)


def analyze(raw):
    rows = raw.splitlines()
    require(len(rows) == 1+len(LINKS) and rows[0] in ("exact", "unavailable", "mismatch"),
            "invalid project check")
    counts = {}
    for (key, *_), line in zip(LINKS, rows[1:]):
        name, _, count = line.partition("|")
        require(name == key and re.fullmatch("absent|[0-9]{1,3}", count), "unexpected Iris result")
        counts[key] = None if count == "absent" else int(count)
    return dict(system="crDroid", project=rows[0], matches=counts,
                unique=all(n == 1 for n in counts.values()), native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    result = analyze(shell("su -c " + shlex.quote(probe())))
    check_identity(shell)
    return result


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
