"""Check Android's boot controller using properties, symlinks and read-only UFS attributes."""
import json
import re
import subprocess
import sys

from device import adb, require, usb_shell
from rehearse import record

PARTS = ("boot_a", "boot_b", "abl_a", "abl_b", "xbl_a", "xbl_b", "xbl_config_a", "xbl_config_b")
CONTROLLER = "1d84000.ufshc"
ROOT = "/sys/devices/platform/soc/" + CONTROLLER


def read_attribute(shell, path, width):
    raw = shell("cat " + path + " 2>/dev/null || echo unavailable")
    if raw == "unavailable":
        return None
    require(re.fullmatch(r"0x0{%d}[012]" % (width - 1), raw), "unexpected UFS boot attribute")
    return int(raw, 16)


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
    locations = {}
    units = {}
    attribute = ROOT + "/attributes/boot_lun_enabled"
    enabled = read_attribute(shell, attribute, 8)
    for name in PARTS:
        path = shell("readlink", "-f", "/dev/block/by-name/" + name)
        require(re.fullmatch(r"/dev/block/sd[a-z]+[1-9][0-9]*", path), "unexpected partition link")
        node = path.split("/")[-1]
        target = shell("readlink", "-f", "/sys/class/block/" + node)
        disk = node.rstrip("0123456789")
        match = re.fullmatch(re.escape(ROOT) + r"/host([0-9]+)/target\1:0:0/\1:0:0:([0-7])/block/"
                             + disk + "/" + node, target)
        require(match, "unexpected controller or SCSI path")
        lun = int(match[2])
        device = target.split("/block/")[0]
        require(units.setdefault(lun, device) == device, "conflicting SCSI address")
        locations[name] = lun
        nodes.add(node)
    require(len(nodes) == len(PARTS), "aliased partitions")
    descriptors = {str(lun): read_attribute(shell, path + "/unit_descriptor/boot_lun_id", 2)
                   for lun, path in units.items()}
    require(read_attribute(shell, attribute, 8) == enabled, "UFS selection changed")
    identity()
    return dict(android_controller=CONTROLLER, slot="b", distinct_links=list(PARTS),
                scsi_luns=locations, ufs_boot_lun_enabled=enabled, unit_boot_lun_ids=descriptors,
                firmware_boot_lun_verified=False, partition_attributes_verified=False,
                native_boot_verified=False)


if __name__ == "__main__":
    try:
        print(json.dumps(observe(), indent=2, sort_keys=True))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
