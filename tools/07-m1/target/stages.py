"""Generate a QEMU-only module sequence from fixed OTA inputs and measured sysfs links."""
import json
import re

from ram.verify import require
from target.bindings import NODES, PIN_NODES, PIN_MODULES

# Policy for this experiment, not a reconstruction of Android startup timing.
BOARD = ("cmd-db", "qcom_rpmh", "clk-rpmh", "rpmh-regulator", "spmi-pmic-arb",
         "qcom-spmi-pmic", "gcc-pineapple", "tcsrcc-pineapple", "icc-debug", "socinfo",
         "icc-bcm-voter", "icc-rpmh", "qnoc-qos", "qnoc-pineapple", "iommu-logger",
         "qcom_iommu_util", "arm_smmu", "msm_gpi", "i2c-msm-geni")
PINS = ("qcom-pdc", "pinctrl-msm", "pinctrl-pineapple")
CHECKS = ("pdc", "tlmm", "gcc", "tcsr", "smmu", "gpi", "qup", "i2c", "pmic", "ucsi", "repeater", "hs", "ss")


def plan(modules, providers, suppliers, controller):
    phys = ("repeater-qti-pmic-eusb2", "phy-msm-snps-eusb2", "phy-msm-ssusb-qmp")
    require(sorted(BOARD) == sorted(suppliers), "supplier set changed")
    early = tuple(m for m in modules if m not in phys) + providers + PINS + BOARD + phys
    require(len(early) == len(set(early)) == 63 and not set(early).intersection(controller),
            "unexpected early set")
    require(controller[-3:] == ("oplus_chg_v2", "wcd_usbss_i2c", "dwc3-msm"),
            "unexpected final modules")
    return early


def extra_nodes(trees):
    usb = trees["topology"]["usb2"]
    require(usb["switch_mode_cell"].endswith("/usb-mode@50") and
            usb["extcon"] == trees["topology"]["paths"]["extcon"], "unexpected USB routing")
    return {"sdam": ("platform", "qcom,spmi-sdam", usb["switch_mode_cell"].rsplit("/", 1)[0],
                     "nvmem_qcom_spmi_sdam"),
            "eud": ("platform", "msm-eud", usb["extcon"], "eud")}


def header(early, controller, bindings, audit, pins, *, measured=None):
    owners = bindings["driver_modules"]
    drivers = bindings["drivers"]
    require(bindings["system"] == "crDroid" and set(owners) == set(drivers) == set(NODES),
            "incomplete hardware record")
    routes = audit["pin_routes"]
    require(pins["system"] == "crDroid" and set(routes["additional_modules"]) == set(PIN_MODULES)
            and pins["modules"] == dict.fromkeys(PIN_MODULES, "visible")
            and set(pins["drivers"]) == set(pins["driver_modules"]) == set(PIN_NODES),
            "incomplete pin records")
    pdc = PIN_NODES["pdc"][2]
    irq = routes["interrupts"]
    require(routes["wakeup_parent"] == pdc and
            irq["pwr_event_irq"]["path"] == routes["interrupt_parent"] and
            all(irq[name]["path"] == pdc for name in ("dp_hs_phy_irq", "dm_hs_phy_irq", "ss_phy_irq")),
            "USB interrupt controller mismatch")
    for key, state, count in (("ss", "default", 1), ("i2c", "default", 2), ("i2c", "sleep", 1)):
        paths = routes["states"][key][state]
        require(len(paths) == len(set(paths)) == count and
                all(path.startswith(PIN_NODES["tlmm"][2] + "/") for path in paths), "pin state mismatch")
    nodes = {**NODES, **PIN_NODES}
    drivers = {**drivers, **pins["drivers"]}
    owners = {**owners, **pins["driver_modules"]}
    for key, (_, _, path) in PIN_NODES.items():
        candidate = routes["candidates"][key]
        require(candidate["node"] == path and not candidate["ancestor"]
                and candidate["module"] == owners[key], "wrong pin owner " + key)
    for name in ("gpi", "i2c", "gcc", "tcsr", "smmu"):
        candidate = audit["candidates"][NODES[name][2]]
        require(not candidate["ancestor"] and candidate["module"] == owners[name],
                "resource owner mismatch " + name)
    dma = audit["resources"]["switch_bus"]["dmas"]
    require(all(dma[k][0]["path"] == NODES["gpi"][2] for k in ("tx", "rx")), "DMA path changed")
    checks = CHECKS
    if measured is not None:
        trees, observed = measured
        extra = extra_nodes(trees)
        checks += tuple(extra)
        require(observed["system"] == "crDroid" and
                observed["matches"] == dict.fromkeys(checks + ("switch", "controller", "core"), 1),
                "incomplete or ambiguous board bindings")
        require(len(controller) == 12 and tuple(controller[-3:]) ==
                ("oplus_chg_v2", "wcd_usbss_i2c", "dwc3-msm"), "changed late stages")
        for key, (bus, driver, path, owner) in extra.items():
            nodes[key] = (bus, None, path)
            drivers[key], owners[key] = driver, owner
    lines = []
    for group, values in (("early", early), ("late", controller)):
        require(all(re.fullmatch("[a-zA-Z0-9_-]+", n) for n in values), "invalid module")
        lines.append("static const char *const " + group + "_files[] = {")
        lines.extend('    "/lib/modules/' + n + '.ko",' for n in values)
        lines.append("};")
    lines.append("static const struct link_check links[] = {")
    for key in checks + ("switch", "controller", "core"):
        bus, _, path = nodes[key]
        driver = drivers[key]
        require(driver and re.fullmatch("[a-zA-Z0-9_,.-]+", driver), "invalid driver name")
        owner = owners[key]
        if key in ("core", "qup"):
            require(owner is None, "unexpected module link")
        else:
            pool = early if key in checks else controller
            require(owner in {m.replace("-", "_") for m in pool}, "wrong stage " + key)
        fields = (key, f"/sys/bus/{bus}/drivers/{driver}", "/sys/firmware/devicetree/base" + path,
                  "/sys/module/" + owner if owner else "")
        lines.append("    {" + ", ".join(map(json.dumps, fields)) + "},")
    lines.extend(["};", f"#define EARLY_LINKS {len(checks)}",
                  f"#define UCSI_INDEX {CHECKS.index('ucsi')}"])
    return "\n".join(lines) + "\n"


def measured_plan(early, report):
    """Extend the virtual board experiment only with the two observed suppliers."""
    outside = [(key, row["driver"], row["module"])
               for key, rows in report["direct_suppliers"].items() for row in rows
               if row["order"] == "outside-plan"]
    require(report["system"] == "crDroid" and sorted(outside) == [
        ("controller", "msm-eud", "eud"),
        ("switch", "qcom,spmi-sdam", "nvmem_qcom_spmi_sdam")], "changed direct suppliers")
    result = tuple(early) + ("nvmem_qcom-spmi-sdam", "eud")
    require(len(set(result)) == len(result) == 65, "changed measured plan")
    return result
