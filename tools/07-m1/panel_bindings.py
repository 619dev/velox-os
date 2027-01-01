# SPDX-License-Identifier: AGPL-3.0-only
"""Check the five pre-DRM links on crDroid, returning only fixed keys and counts."""
import json
import shlex

from device import adb, require, usb_shell
from initrd_range import check_identity
from rehearse import record
from target.panel_resources import prerequisites
from usb_bindings import SCRIPT


def probe():
    checks = prerequisites(record("panel-resources")["candidates"],
                           record("crdroid-pins"), record("crdroid-bindings"))
    lines = []
    for key, driver, node, owner in checks:
        lines.append(shlex.join(["inspect", key, "platform",
                                 driver.removeprefix("/sys/bus/platform/drivers/"),
                                 node.removeprefix("/sys/firmware/devicetree/base"),
                                 owner.removeprefix("/sys/module/")]))
    return SCRIPT + "\n".join(lines) + "\n"


def analyze(raw):
    expected = ("pdc", "tlmm", "gcc", "smmu", "dispcc")
    rows = raw.splitlines()
    require(len(rows) == len(expected), "incomplete display bindings")
    counts = {}
    for key, row in zip(expected, rows):
        name, value = row.split("|")
        require(name == key and value.isascii() and value.isdigit() and len(value) <= 3,
                "invalid display binding")
        counts[key] = int(value)
    return dict(system="crDroid", matches=counts, unique=all(n == 1 for n in counts.values()),
                native_boot_verified=False)


def observe(run=adb):
    shell = usb_shell(run)
    check_identity(shell)
    raw = shell("su -c " + shlex.quote(probe()))
    check_identity(shell)
    return analyze(raw)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
