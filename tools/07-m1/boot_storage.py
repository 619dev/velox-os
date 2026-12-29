"""Check Android's boot controller using properties and symlinks only."""
import json
import re
import subprocess
import sys

from device import adb, require, usb_shell
from rehearse import record

PARTS = ("boot_a", "boot_b", "abl_a", "abl_b")
CONTROLLER = "1d84000.ufshc"


def observe(run=adb):
    shell = usb_shell(run)
    expected = {"ro.product.model": "PJD110", "ro.build.fingerprint": record("receipt")["build"],
                "sys.boot_completed": "1", "ro.bootmode": "normal", "ro.boot.slot_suffix": "_b",
                "ro.boot.bootdevice": CONTROLLER}

    def identity():
        for key, value in expected.items():
            require(shell("getprop", key) == value, "different " + key)

    identity()
    nodes = set()
    for name in PARTS:
        path = shell("readlink", "-f", "/dev/block/by-name/" + name)
        require(re.fullmatch(r"/dev/block/sd[a-z]+[1-9][0-9]*", path), "unexpected partition link")
        node = path.split("/")[-1]
        target = shell("readlink", "-f", "/sys/class/block/" + node)
        require(target.startswith("/sys/devices/") and CONTROLLER in target.split("/")
                and target.endswith("/" + node), "unexpected controller")
        nodes.add(node)
    require(len(nodes) == len(PARTS), "aliased partitions")
    identity()
    return dict(android_controller=CONTROLLER, slot="b", distinct_links=list(PARTS),
                firmware_boot_lun_verified=False, partition_attributes_verified=False,
                native_boot_verified=False)


if __name__ == "__main__":
    try:
        print(json.dumps(observe(), indent=2, sort_keys=True))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
