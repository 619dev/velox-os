"""Read selected USB driver links on a pinned crDroid transport. No sysfs writes."""
import json
import re

from device import adb, require, usb_shell
from rehearse import record

NODES = {
    "controller": ("platform", "a600000.*", "/soc/ssusb@a600000"),
    "core": ("platform", "a600000.*", "/soc/ssusb@a600000/dwc3@a600000"),
    "hs": ("platform", "88e3000.*", "/soc/hsphy@88e3000"),
    "ss": ("platform", "88e8000.*", "/soc/ssphy@88e8000"),
    "i2c": ("platform", "a8c000.*", "/soc/qcom,qupv3_1_geni_se@ac0000/i2c@a8c000"),
    "switch": ("i2c", "*-000e", "/soc/qcom,qupv3_1_geni_se@ac0000/i2c@a8c000/wcd939x_i2c@e"),
    "gcc": ("platform", "100000.*", "/soc/clock-controller@100000"),
    "smmu": ("platform", "15000000.*", "/soc/apps-smmu@15000000"),
}


def observe(run=adb):
    shell = usb_shell(run)
    expected = {"ro.product.model": "PJD110", "ro.crdroid.device": "waffle",
                "ro.build.fingerprint": record("receipt")["build"], "ro.boot.slot_suffix": "_b",
                "sys.boot_completed": "1", "ro.bootmode": "normal", "ro.boot.dtb_idx": "2",
                "ro.boot.dtbo_idx": "11", "ro.boot.prjname": "22825"}

    def verify():
        for key, value in expected.items():
            require(shell("getprop", key) == value, "unexpected " + key)
        require(shell("uname", "-r") == record("usb")["kernel"], "wrong kernel")

    verify()
    drivers = {}
    for name, (bus, pattern, path) in NODES.items():
        # No access or different device naming must not be reported as unbound.
        cmd = (f'for d in /sys/bus/{bus}/devices/{pattern}; do '
               f'[ "$(readlink -f "$d/of_node" 2>/dev/null)" = "/sys/firmware/devicetree/base{path}" ] || continue; '
               'readlink "$d/driver" 2>/dev/null || echo unknown; done; true')
        value = shell(cmd)
        if value in ("", "unknown"):
            drivers[name] = None
        else:
            require(re.fullmatch(r"(?:\.\./)+bus/" + bus + r"/drivers/[a-zA-Z0-9_.:-]+", value),
                    "ambiguous driver link " + name)
            drivers[name] = value.rsplit("/", 1)[1]
    modules = {}
    for name in ("i2c_msm_geni", "msm_gpi", "wcd_usbss_i2c", "dwc3_msm", "oplus_chg_v2"):
        result = shell(f"if [ -d /sys/module/{name} ]; then echo visible; else echo unknown; fi")
        require(result in ("visible", "unknown"), "bad sysfs response")
        modules[name] = result
    verify()
    return dict(drivers=drivers, modules=modules, system="crDroid", native_boot_verified=False)


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2, sort_keys=True))
