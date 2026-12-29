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
DRIVERS = {"phy-msm-ssusb-qmp": "msm-usb-ssphy-qmp",
           "repeater-qti-pmic-eusb2": "eusb2-repeater", "phy-msm-snps-eusb2": "msm_eusb2_phy"}


def validate(log, name, mode):
    release = {"stock": "6.1.174-gf870a38a2536", "target": "6.1.174-velox-target"}[name]
    sequence = ["Linux version " + release + " ", "Machine model: linux,dummy-virt",
                "Load bootconfig: 232 bytes", "Run /velox-init as init process"]
    require(not any(x in log for x in ("Kernel panic", "Oops:", "BUG:", "WARNING:",
            "Decoding failed", "disagrees about version", "CFI failure", "module verification failed")),
            "kernel failure")
    files = sorted(x[9:] for x in log.splitlines() if x.startswith("BTF_FILE "))
    warnings = [x.split("] ")[-1] for x in log.splitlines() if "BTF mismatch" in x or "BPF:" in x]
    require(not warnings or name == "target", "unexpected stock BTF warning")
    if mode in ("phy", "providers"):
        require("Unknown symbol" not in log and "vmlinux" in files, "module or BTF inventory failure")
        selected = MODULES + (PROVIDERS if mode == "providers" else ())
        expected = sorted(["vmlinux"] + [s.replace("-", "_") for s in selected])
        require(files == expected or (name == "target" and files == ["vmlinux"]
                and any("BTF mismatch" in s for s in warnings)), "unexpected module BTF inventory")
        for module in selected:
            sequence.append(f"PHY /lib/modules/{module}.ko errno=0\n")
            if module in DRIVERS:
                sequence.append(f"PHY {module.replace('-', '_')} platform:{DRIVERS[module]}\n")
        if mode == "providers":
            sequence.extend(["PHY pmic_glink platform:pmic_glink\n", "PHY ucsi_glink platform:ucsi_glink\n"])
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
    sequence.append("reboot: Power down")
    require(log.count(" as init process") == log.count("VELOX07 ") == 1 and
            sum(x.startswith("PHY ") for x in log.splitlines()) ==
            sum(x.startswith("PHY ") for x in sequence), "unexpected activity")
    require(all(log.count(x) == 1 for x in sequence), "missing or repeated event")
    positions = [log.index(x) for x in sequence]
    require(positions == sorted(positions), "wrong event order")
    warnings.extend(x.split("] ")[-1] for x in log.splitlines() if "DebugSymbol:" in x)
    return dict(btf_files=files, diagnostics=warnings, result=sequence[-2].strip())


def frontier(modules, group):
    # Follow actual versioned imports. Never insert the controller or charger.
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


def run():
    from target.interfaces import inventory, compare, kernel_exports
    modules, groups = inventory(Path("/vendor_boot.img").read_bytes())
    core = kernel_exports(Path("/target/vmlinux.symvers").read_text())
    loaded = set()
    for module in MODULES + PROVIDERS:
        loaded.add(module.replace("-", "_"))
        require(not compare(core, modules, loaded)["errors"], "provider ordering changed: " + module)
    report = dict(controller=frontier(modules, groups["usb"]), cases={}, modules=MODULES, extra_providers=PROVIDERS,
                  native_boot_verified=False, physical_usb_verified=False, controller_loaded=False)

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
    print(providers, flush=True)

    record = json.loads(Path("/record/target.json").read_text())
    boot = Path("/boot.img").read_bytes()
    parts = json.loads(Path("/record/receipt.json").read_text())["partitions"]
    require(digest(boot) == parts["boot"]["sha256"], "wrong OTA boot")
    Path("stock").write_bytes(boot[4096:4096 + int.from_bytes(boot[8:12], "little")])
    require(digest(Path("/target/Image").read_bytes()) == record["kernel_sha256"], "wrong target")
    ram = Path("/target/normal.initrd").read_bytes()
    require(digest(ram) == record["external_initrd_sha256"], "wrong vendor ramdisk")
    subprocess.run(["gcc", "-DVELOX_PHY_TEST", "-std=c11", "-Wall", "-Wextra", "-Werror",
                    "-Os", "-static", "-s", "-Wl,--build-id=none", "/board/start.c", "-o", "probe"],
                   check=True)
    extra = compress(gzip.decompress(archive(Path("probe").read_bytes(), overlay=True)))
    Path("test.initrd").write_bytes(extra + ram)
    for name, kernel, args in (("stock", "stock", "bootconfig rdinit=/velox-init"),
                               ("target", "/target/Image", "")):
        for mode in ("no-pmic", "providers", "phy", "orphan"):
            log = Path(f"{name}-{mode}.log")
            subprocess.run(COMMAND + ["-kernel", kernel, "-initrd", "test.initrd",
                                      "-serial", "file:" + str(log), "-append",
                                      f"console=ttyAMA0 ro panic=1 {args} CASE={mode}"],
                           check=True, timeout=90)
            evidence = validate(log.read_text(errors="replace"), name, mode)
            report["cases"][log.stem] = evidence
            print(log, evidence, flush=True)
    Path("report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    run()
