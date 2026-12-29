"""Read only allowlisted boot properties and driver presence on the owner's PJD110."""
import json
import subprocess
import sys

from device import adb, require, usb_shell
from rehearse import record

ROOT = "/sys/firmware/devicetree/base"
REGION = ROOT + "/reserved-memory/ramoops_region"
CHARGER = ROOT + "/soc/qcom,pmic_glink/qcom,battery_charger"


def observe(run=adb):
    shell = usb_shell(run)
    ota, usb, trees = (record(k) for k in ("receipt", "usb", "controller-trees"))
    expected = {"ro.product.model": "PJD110", "ro.crdroid.device": "waffle",
                "ro.build.fingerprint": ota["build"], "ro.boot.slot_suffix": "_b",
                "sys.boot_completed": "1", "ro.bootmode": "normal"}

    def identity():
        for key, value in expected.items():
            require(shell("getprop", key) == value, "unexpected " + key)
        return tuple(shell("getprop", "ro.boot." + k) for k in ("dtb_idx", "dtbo_idx", "prjname"))

    ids = identity()
    require(ids == ("2", "11", "22825"), "unreviewed board selection")
    base, overlay, project = map(int, ids)
    name = f"board{overlay}.dtbo"
    require(trees["base"] == f"base{base}.dtb" and trees["candidates"][name] == [project],
            "OTA board mismatch")
    require(shell("uname", "-r") == usb["kernel"], "kernel changed")
    require(shell("zcat /proc/config.gz | sha256sum").split()[:1] == [usb["config_sha256"]],
            "kernel configuration changed")
    props = set(shell("ls", "-1", REGION).splitlines())
    require({"size", "console-size", "pmsg-size", "alloc-ranges"} <= props, "ramoops layout")
    drivers = shell("ls", "-1", "/sys/bus/platform/drivers/ramoops").splitlines()
    mounts = shell("grep -w pstore /proc/mounts").splitlines()
    bound = "reserved-memory:ramoops_region" in drivers
    mounted = any(line.split()[:3] == ["pstore", "/sys/fs/pstore", "pstore"] for line in mounts)
    access = shell("if [ -r /sys/fs/pstore ] && [ -x /sys/fs/pstore ]; then echo yes; else echo no; fi")
    require(access in ("yes", "no"), "unknown pstore access")
    charger = shell("ls -1 " + CHARGER + " 2>/dev/null || echo unavailable").splitlines()
    feature = "oplus,usb_aicl_enhance" in charger
    if feature:
        require(trees["aicl_by_overlay"][name]["enhance"] is True, "charger mismatch")
    require(identity() == ids, "boot identity changed")
    return dict(slot="b", kernel=usb["kernel"], reported_base=base, reported_overlay=overlay,
                reported_project=project, charger_enhance_seen=feature, ramoops_bound=bound,
                pstore_mounted=mounted, pstore_directory_access=access == "yes",
                physical_log_retrieval_verified=False, temporary_boot_verified=False)


if __name__ == "__main__":
    try:
        print(json.dumps(observe(), indent=2, sort_keys=True))
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
