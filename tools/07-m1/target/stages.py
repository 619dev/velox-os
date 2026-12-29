"""Generate a QEMU-only module sequence from fixed OTA inputs and measured sysfs links."""
import json
import re

from ram.verify import require
from target.bindings import NODES

# Policy for this experiment, not a reconstruction of Android startup timing.
BOARD = ("cmd-db", "qcom_rpmh", "clk-rpmh", "rpmh-regulator", "spmi-pmic-arb",
         "qcom-spmi-pmic", "gcc-pineapple", "tcsrcc-pineapple", "icc-debug", "socinfo",
         "icc-bcm-voter", "icc-rpmh", "qnoc-qos", "qnoc-pineapple", "iommu-logger",
         "qcom_iommu_util", "arm_smmu", "msm_gpi", "i2c-msm-geni")
CHECKS = ("gcc", "tcsr", "smmu", "gpi", "qup", "i2c", "pmic", "ucsi", "repeater", "hs", "ss")


def plan(modules, providers, suppliers, controller):
    phys = ("repeater-qti-pmic-eusb2", "phy-msm-snps-eusb2", "phy-msm-ssusb-qmp")
    require(sorted(BOARD) == sorted(suppliers), "supplier set changed")
    early = tuple(m for m in modules if m not in phys) + providers + BOARD + phys
    require(len(early) == len(set(early)) == 60 and not set(early).intersection(controller),
            "unexpected early set")
    require(controller[-3:] == ("oplus_chg_v2", "wcd_usbss_i2c", "dwc3-msm"),
            "unexpected final modules")
    return early


def header(early, controller, bindings, audit):
    owners = bindings["driver_modules"]
    drivers = bindings["drivers"]
    require(bindings["system"] == "crDroid" and set(owners) == set(drivers) == set(NODES),
            "incomplete hardware record")
    for name in ("gpi", "i2c", "gcc", "tcsr", "smmu"):
        candidate = audit["candidates"][NODES[name][2]]
        require(not candidate["ancestor"] and candidate["module"] == owners[name],
                "resource owner mismatch " + name)
    dma = audit["resources"]["switch_bus"]["dmas"]
    require(all(dma[k][0]["path"] == NODES["gpi"][2] for k in ("tx", "rx")), "DMA path changed")
    lines = []
    for group, values in (("early", early), ("late", controller)):
        require(all(re.fullmatch("[a-zA-Z0-9_-]+", n) for n in values), "invalid module")
        lines.append("static const char *const " + group + "_files[] = {")
        lines.extend('    "/lib/modules/' + n + '.ko",' for n in values)
        lines.append("};")
    lines.append("static const struct link_check links[] = {")
    for key in CHECKS + ("switch", "controller", "core"):
        bus, _, path = NODES[key]
        driver = drivers[key]
        require(driver and re.fullmatch("[a-zA-Z0-9_.-]+", driver), "invalid driver name")
        owner = owners[key]
        if key in ("core", "qup"):
            require(owner is None, "unexpected module link")
        else:
            pool = early if key in CHECKS else controller
            require(owner in {m.replace("-", "_") for m in pool}, "wrong stage " + key)
        fields = (key, f"/sys/bus/{bus}/drivers/{driver}", "/sys/firmware/devicetree/base" + path,
                  "/sys/module/" + owner if owner else "")
        lines.append("    {" + ", ".join(map(json.dumps, fields)) + "},")
    lines.extend(["};", f"#define EARLY_LINKS {len(CHECKS)}"])
    return "\n".join(lines) + "\n"
