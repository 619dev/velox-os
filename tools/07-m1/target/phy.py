"""Compare OTA module registration on two unmodified ARM64 kernels under QEMU."""
import gzip
import json
from pathlib import Path
import subprocess

from builtin.check import digest
from ram.package import archive
from ram.start import compress
from ram.verify import require
from target.fixture import COMMAND
from target.stages import CHECKS, PINS, header, measured_plan, plan


MODULES = ("phy-msm-ssusb-qmp", "repeater", "repeater-qti-pmic-eusb2", "gh_arm_drv",
           "gh_dbl", "gh_msgq", "gh_rm_drv", "qcom-scm", "phy-msm-snps-eusb2")
PROVIDERS = ("redriver", "debug_symbol", "qcom_hwspinlock", "smem", "secure_buffer",
             "gh_mem_notifier", "mem_buf_dev", "msm_dma_iommu_mapping", "qcom_dma_heaps",
             "minidump", "qcom_ipc_logging", "crm", "proxy-consumer", "debug-regulator",
             "gdsc-regulator", "clk-qcom",
             "qcom_aoss", "qcom_glink", "qcom_glink_smem", "qcom_smd", "rproc_qcom_common",
             "qmi_helpers", "pdr_interface", "pmic_glink", "ucsi_glink", "qti-regmap-debugfs",
             "oplus_mm_kevent", "oplus_mm_kevent_fb",
             "oplusboot", "oplus_ftm_mode", "oplus_charger_present", "boot_mode")
SUPPLIERS = ("cmd-db", "gcc-pineapple", "icc-debug", "iommu-logger", "msm_gpi", "qcom_iommu_util",
             "qcom-spmi-pmic", "qnoc-qos", "socinfo", "spmi-pmic-arb", "tcsrcc-pineapple",
             "arm_smmu", "i2c-msm-geni", "qcom_rpmh", "clk-rpmh", "icc-bcm-voter",
             "rpmh-regulator", "icc-rpmh", "qnoc-pineapple")
CONTROLLER = ("buildvariant", "oplus_bsp_boot_projectinfo", "device_info", "kernel_fb", "olc",
              "panel_event_notifier", "test-kit", "ufcs_class", "oplus_bsp_fw_update",
              "oplus_chg_v2", "wcd_usbss_i2c", "dwc3-msm")
DRIVERS = {"phy-msm-ssusb-qmp": "msm-usb-ssphy-qmp",
           "repeater-qti-pmic-eusb2": "eusb2-repeater", "phy-msm-snps-eusb2": "msm_eusb2_phy"}


def validate(log, name, mode, *, end="reboot: Power down", measured=None, adsp=False):
    release = {"stock": "6.1.174-gf870a38a2536", "target": "6.1.174-velox-target"}[name]
    sequence = ["Linux version " + release + " ", "Machine model: linux,dummy-virt",
                "Load bootconfig: 232 bytes", "Run /velox-init as init process"]
    require(not any(x in log for x in ("Kernel panic", "Oops:", "BUG:", "WARNING:",
            "Decoding failed", "disagrees about version", "CFI failure", "module verification failed")),
            "kernel failure")
    files = sorted(x[9:] for x in log.splitlines() if x.startswith("BTF_FILE "))
    warnings = [x.split("] ")[-1] for x in log.splitlines() if "BTF mismatch" in x or "BPF:" in x]
    require(not warnings or name == "target", "unexpected stock BTF warning")
    if mode in ("staged", "wait-board"):
        early = plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER)
        checks = CHECKS
        if measured is not None:
            early = measured_plan(early, measured)
            checks += ("sdam", "eud")
        if adsp:
            from target.adsp_route import EXTRA
            require(mode == "wait-board" and measured is not None, "invalid ADSP fixture")
            early += EXTRA
        require(not files and "Unknown symbol" not in log, "unexpected stage diagnostics")
        sequence.extend(f"PHY /lib/modules/{m}.ko errno=0\n" for m in early)
        if mode == "wait-board":
            require("oplus_chg_modules_init" not in log and "kernel_fw_update_init" not in log,
                    "late initialization before binding")
            sequence.extend(f"WAIT {key}\n" for key in checks)
            sequence.append("VELOX07 stopped before charger\n")
        else:
            sequence.extend(f"PHY /lib/modules/{m}.ko errno=0\n" for m in CONTROLLER)
            sequence.extend(f"DRIVER {key} registered\n" for key in checks + ("switch", "controller", "core"))
            sequence.append("VELOX07 staged unbound no-udc\n")
        require([s for s in log.splitlines() if s.startswith(("DRIVER ", "WAIT "))] ==
                [s.strip() for s in sequence if s.startswith(("DRIVER ", "WAIT "))], "bad binding events")
    elif mode in ("phy", "providers", "controller", "resources", "no-charger"):
        selected = MODULES if mode == "phy" else MODULES + PROVIDERS
        if mode != "no-charger":
            require("Unknown symbol" not in log and "vmlinux" in files, "module or BTF inventory failure")
            extra = SUPPLIERS if mode == "resources" else ()
            loaded = selected + extra + (CONTROLLER if mode in ("controller", "resources") else ())
            expected = sorted(["vmlinux"] + [s.replace("-", "_") for s in loaded])
            require(files == expected or (name == "target" and files == ["vmlinux"]
                    and any("BTF mismatch" in s for s in warnings)), "unexpected module BTF inventory")
        for module in selected:
            sequence.append(f"PHY /lib/modules/{module}.ko errno=0\n")
            if module in DRIVERS:
                sequence.append(f"PHY {module.replace('-', '_')} platform:{DRIVERS[module]}\n")
        if mode != "phy":
            sequence.extend(["PHY pmic_glink platform:pmic_glink\n", "PHY ucsi_glink platform:ucsi_glink\n"])
        if mode == "resources":
            sequence.extend(f"PHY /lib/modules/{m}.ko errno=0\n" for m in SUPPLIERS)
        if mode in ("controller", "resources"):
            for module in CONTROLLER:
                if module == "oplus_chg_v2":
                    sequence.append("find 60 oplus chg module")
                sequence.append(f"PHY /lib/modules/{module}.ko errno=0\n")
            sequence.extend(["PHY wcd_usbss_i2c i2c:wcd-usbss-i2c-driver\n",
                             "PHY dwc3_msm platform:msm-dwc3\n", "PHY unbound no-udc\n"])
        if mode == "no-charger":
            require(not files and log.count("Unknown symbol") == 4, "bad switch control")
            for driver, module, symbols in (
                    ("wcd_usbss_i2c", "wcd_usbss_i2c", ("register_chg_glink_notifier",
                                                        "unregister_chg_glink_notifier")),
                    ("dwc3_msm", "dwc3-msm", ("wcd_usbss_dpdm_switch_update", "wcd_usbss_switch_update"))):
                missing = [f"{driver}: Unknown symbol {symbol} (err -2)" for symbol in symbols]
                sequence.extend(sorted(missing, key=log.find))
                sequence.append(f"PHY /lib/modules/{module}.ko errno=2\n")
            sequence.append("VELOX07 controller dependency rejected\n")
        else:
            sequence.append("VELOX07 phy drivers registered\n")
    elif mode == "no-pmic":
        missing = ["Unknown symbol pmic_glink_" + key + " (err -2)"
                   for key in ("register_client", "unregister_client", "write")]
        missing.extend("Unknown symbol ipc_log_" + key + " (err -2)"
                       for key in ("context_create", "context_destroy", "string"))
        require(not files and log.count("Unknown symbol") == len(missing) and
                all(x in log for x in missing), "unexpected UCSI dependencies")
        sequence.extend(sorted(missing, key=log.index))
        sequence.extend(["PHY /lib/modules/ucsi_glink.ko errno=2\n", "VELOX07 role dependency rejected\n"])
    else:
        require(mode == "orphan" and not files and log.count("Unknown symbol") == 2, "bad control")
        sequence.extend(["Unknown symbol usb_add_repeater_dev (err -2)",
                         "Unknown symbol usb_remove_repeater_dev (err -2)",
                         "PHY /lib/modules/repeater-qti-pmic-eusb2.ko errno=2\n",
                         "VELOX07 phy dependency rejected\n"])
    sequence.append(end)
    require(log.count(" as init process") == log.count("VELOX07 ") == 1 and
            sum(x.startswith("PHY ") for x in log.splitlines()) ==
            sum(x.startswith("PHY ") for x in sequence), "unexpected activity")
    require(all(log.count(x) == 1 for x in sequence), "missing or repeated event")
    positions = [log.index(x) for x in sequence]
    require(positions == sorted(positions), "wrong event order")
    warnings.extend(x.split("] ")[-1] for x in log.splitlines() if any(
        marker in x for marker in ("DebugSymbol:", "[ERROR]", "feedback: cmd pointer is null")))
    return dict(btf_files=files, diagnostics=warnings, result=sequence[-2].strip())


def frontier(modules, group):
    # Snapshot after the 41-module baseline, before the controller trial.
    loaded = {n.replace("-", "_") for n in MODULES + PROVIDERS}
    require(loaded <= group, "unexpected module selection")
    remaining = group - loaded
    result = {}
    for name in sorted(remaining):
        symbols = modules[name]["exported"].keys() & modules["dwc3_msm"]["required"].keys()
        if symbols:
            result[name] = sorted(symbols)
    require(result == {"wcd_usbss_i2c": ["wcd_usbss_dpdm_switch_update", "wcd_usbss_switch_update"]},
            "unexpected controller dependencies")
    return dict(remaining_including_controller=len(remaining), missing_direct_providers=result)


def prepare(restart=False, *, measured=None, adsp=False):
    from target.interfaces import inventory, compare, kernel_exports
    modules, groups = inventory(Path("/vendor_boot.img").read_bytes())
    core = kernel_exports(Path("/target/vmlinux.symvers").read_text())
    loaded = set()
    for module in MODULES + PROVIDERS:
        loaded.add(module.replace("-", "_"))
        require(not compare(core, modules, loaded)["errors"], "provider ordering changed: " + module)
    report = dict(baseline_controller=frontier(modules, groups["usb"]), cases={}, modules=MODULES, extra_providers=PROVIDERS,
                  native_boot_verified=False, physical_usb_verified=False, controller_modules=CONTROLLER, controller_bound=False)

    switch = compare(core, modules, loaded | {"wcd_usbss_i2c"})["errors"]
    require(set(switch) == {"wcd_usbss_i2c"} and set(switch["wcd_usbss_i2c"]) == {"missing"},
            "unexpected USB switch dependencies")
    missing = set(switch["wcd_usbss_i2c"]["missing"])
    providers = {}
    for key in sorted(groups["usb"] - loaded):
        supplied = missing & modules[key]["exported"].keys()
        if supplied:
            providers[key] = sorted(supplied)
    require(missing and set().union(*providers.values()) == missing, "missing USB switch provider")
    report["switch_missing_direct_providers"] = providers
    require(providers == {"oplus_chg_v2": ["register_chg_glink_notifier",
                                         "unregister_chg_glink_notifier"]}, "unexpected notifier owner")
    for module in CONTROLLER:
        key = module.replace("-", "_")
        require(key in groups["usb"] - loaded, "unknown or repeated controller module")
        loaded.add(key)
        require(not compare(core, modules, loaded)["errors"], "controller ordering changed: " + key)
    require(loaded == groups["usb"], "incomplete USB module set")
    report["usb_module_count"] = len(loaded)
    audit = json.loads(Path("/record/usb-resources.json").read_text())
    require([s.replace("-", "_") for s in SUPPLIERS] == audit["symbol_order_after_usb"],
            "resource audit changed")
    extended = {s.replace("-", "_") for s in MODULES + PROVIDERS}
    for module in SUPPLIERS + CONTROLLER:
        key = module.replace("-", "_")
        require(key not in extended, "duplicate module " + key)
        extended.add(key)
        require(not compare(core, modules, extended)["errors"], "resource ordering changed: " + key)
    report["resource_modules"] = SUPPLIERS
    report["qemu_module_count"] = len(extended)

    bindings = json.loads(Path("/record/crdroid-bindings.json").read_text())
    early = plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER)
    loaded = set()
    for m in early + CONTROLLER:
        loaded.add(m.replace("-", "_"))
        require(not compare(core, modules, loaded)["errors"], "staged order mismatch " + m)
    require(loaded == extended | {m.replace("-", "_") for m in PINS}, "staged set differs")
    pins = json.loads(Path("/record/crdroid-pins.json").read_text())
    evidence = None
    if measured is not None:
        early = measured_plan(early, measured)
        evidence = tuple(json.loads(Path("/record/" + name + ".json").read_text())
                         for name in ("controller-trees", "usb-bindings"))
        loaded.clear()
        for m in early + CONTROLLER:
            key = m.replace("-", "_")
            require(key not in loaded and key in modules, "invalid measured module " + m)
            refs = compare(core, modules, loaded | {key})
            require(not refs["errors"], "measured order mismatch " + m)
            loaded.add(key)
        report["matching_references"] = refs["matching_references"]
    if adsp:
        from target.adsp_route import audit_route
        require(measured is not None and not restart, "ADSP is diskless stop-only")
        report["adsp"] = audit_route(core, modules, early)
    Path("stages.h").write_text(header(early, CONTROLLER, bindings, audit, pins, measured=evidence))
    report["staged_module_count"] = len(loaded)
    report["early_order"] = early
    profile = "strict-target" if measured is not None else "target"
    record = json.loads(Path("/record/" + profile + ".json").read_text())
    boot = Path("/boot.img").read_bytes()
    parts = json.loads(Path("/record/receipt.json").read_text())["partitions"]
    require(digest(boot) == parts["boot"]["sha256"], "wrong OTA boot")
    Path("stock").write_bytes(boot[4096:4096 + int.from_bytes(boot[8:12], "little")])
    require(digest(Path("/target/Image").read_bytes()) == record["kernel_sha256"], "wrong target")
    ram = Path("/target/normal.initrd").read_bytes()
    require(digest(ram) == record["external_initrd_sha256"], "wrong vendor ramdisk")
    flags = ["-DVELOX_RETURN_TEST"] if restart else []
    if adsp:
        flags.append("-DVELOX_ADSP_LAB")
    subprocess.run(["gcc", *flags, "-I/proof", "-DVELOX_PHY_TEST", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-Os", "-static", "-s", "-Wl,--build-id=none", "/board/start.c", "-o", "probe"],
                   check=True)
    extra = compress(gzip.decompress(archive(Path("probe").read_bytes(), overlay=True)))
    Path("test.initrd").write_bytes(extra + ram)
    return report


def run():
    report = prepare()
    for name, kernel, args in (("stock", "stock", "bootconfig rdinit=/velox-init"),
                               ("target", "/target/Image", "")):
        for mode in ("staged", "wait-board", "resources", "no-charger", "controller", "no-pmic", "providers", "phy", "orphan"):
            log = Path(f"{name}-{mode}.log")
            subprocess.run(COMMAND + ["-kernel", kernel, "-initrd", "test.initrd",
                                      "-serial", "file:" + str(log), "-append",
                                      f"console=ttyAMA0 ro panic=1 {args} CASE={mode}"],
                           check=True, timeout=90)
            evidence = validate(log.read_text(errors="replace"), name, mode)
            report["cases"][log.stem] = evidence
            print(log, evidence["result"], flush=True)
    Path("report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    run()
