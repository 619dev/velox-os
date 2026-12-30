"""Read selected USB driver links on a pinned crDroid transport. No sysfs writes."""
import argparse
import json
import re
import posixpath

from device import adb, require, usb_shell
from rehearse import record

PIN_NODES = {
    "pdc": ("platform", "b220000.*", "/soc/interrupt-controller@b220000"),
    "tlmm": ("platform", "f000000.*", "/soc/pinctrl@f000000"),
}
PIN_MODULES = ("qcom_pdc", "pinctrl_msm", "pinctrl_pineapple")

NODES = {
    "controller": ("platform", "a600000.*", "/soc/ssusb@a600000"),
    "core": ("platform", "a600000.*", "/soc/ssusb@a600000/dwc3@a600000"),
    "hs": ("platform", "88e3000.*", "/soc/hsphy@88e3000"),
    "ss": ("platform", "88e8000.*", "/soc/ssphy@88e8000"),
    "i2c": ("platform", "a8c000.*", "/soc/qcom,qupv3_1_geni_se@ac0000/i2c@a8c000"),
    "switch": ("i2c", "*-000e", "/soc/qcom,qupv3_1_geni_se@ac0000/i2c@a8c000/wcd939x_i2c@e"),
    "gcc": ("platform", "100000.*", "/soc/clock-controller@100000"),
    "smmu": ("platform", "15000000.*", "/soc/apps-smmu@15000000"),
    "tcsr": ("platform", "1f40000.*", "/soc/clock-controller@1f40000"),
    "gpi": ("platform", "a00000.*", "/soc/qcom,gpi-dma@a00000"),
    "qup": ("platform", "ac0000.*", "/soc/qcom,qupv3_1_geni_se@ac0000"),
    "pmic": ("platform", "soc:qcom,pmic_glink", "/soc/qcom,pmic_glink"),
    "ucsi": ("platform", "soc:qcom,pmic_glink:qcom,ucsi", "/soc/qcom,pmic_glink/qcom,ucsi"),
    "repeater": ("platform", "*:qcom,eusb2-repeater@fd00",
                 "/soc/qcom,spmi@c42d000/qcom,pm8550b@7/qcom,eusb2-repeater@fd00"),
}


def binding(rows, bus, path):
    # Android shell can read the relative links even when following of_node is denied.
    matches = []
    for row in rows.splitlines():
        device, node, driver, module = row.split("|")
        if not device or not node:
            continue
        base = posixpath.normpath(posixpath.join("/sys/bus/" + bus + "/devices", device))
        require(base.startswith("/sys/devices/platform/soc/"), "unexpected device path")
        if posixpath.normpath(posixpath.join(base, node)) != "/sys/firmware/devicetree/base" + path:
            continue
        target = posixpath.normpath(posixpath.join(base, driver)) if driver else None
        if target:
            require(re.fullmatch("/sys/bus/" + bus + r"/drivers/[a-zA-Z0-9_.:-]+", target),
                    "unexpected driver path")
        owner = posixpath.normpath(posixpath.join(target, module)) if target and module else None
        if owner:
            require(re.fullmatch(r"/sys/module/[a-zA-Z0-9_-]+", owner), "unexpected module path")
        matches.append((target and posixpath.basename(target), owner and posixpath.basename(owner)))
    require(len(matches) <= 1, "ambiguous driver link")
    return matches[0] if matches else (None, None)


def observe(run=adb, *, pins=False):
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
    drivers, owners = {}, {}
    for name, (bus, pattern, path) in (PIN_NODES if pins else NODES).items():
        cmd = (f'for d in /sys/bus/{bus}/devices/{pattern}; do '
               '[ -L "$d" ] || continue; '
               'echo "$(readlink "$d")|$(readlink "$d/of_node")|$(readlink "$d/driver")|'
               '$(readlink "$d/driver/module")"; done 2>/dev/null; true')
        drivers[name], owners[name] = binding(shell(cmd), bus, path)
    modules = {}
    normal = ("i2c_msm_geni", "msm_gpi", "wcd_usbss_i2c", "dwc3_msm", "oplus_chg_v2")
    for name in (PIN_MODULES if pins else normal):
        result = shell(f"if [ -d /sys/module/{name} ]; then echo visible; else echo unknown; fi")
        require(result in ("visible", "unknown"), "bad sysfs response")
        modules[name] = result
    verify()
    return dict(drivers=drivers, driver_modules=owners, modules=modules, system="crDroid",
                native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pins", action="store_true")
    print(json.dumps(observe(pins=parser.parse_args().pins), indent=2, sort_keys=True))
