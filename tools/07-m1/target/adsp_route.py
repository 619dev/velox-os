# SPDX-License-Identifier: AGPL-3.0-only
"""Diskless ADSP dependency control. No phone DT, firmware or boot trigger in the guest."""
from collections import Counter
import json
from pathlib import Path
import subprocess

from ram.verify import require
from target.fixture import merged_board
from target.interfaces import compare
from target.phy import CONTROLLER, prepare, validate
from target.poweroff import command, observe, check_start
from target.usb_entry import record

EXTRA = ("qcom-ipcc", "smp2p", "mdt_loader", "qcom_pil_info", "qcom_ramdump",
         "qcom_sysmon", "buildvariant", "snd_event_dlkm", "q6_pdr_dlkm", "qcom_q6v5",
         "oplus_bsp_boot_projectinfo", "q6_notifier_dlkm", "qcom_q6v5_pas",
         "gpr_dlkm", "spf_core_dlkm", "adsp_loader_dlkm")
ADSP = "/soc/remoteproc-adsp@03000000"
EDGE = ADSP + "/glink-edge"
PMIC = "/soc/qcom,pmic_glink"
IPCC = "/soc/qcom,ipcc@406000"
SMP = "/soc/qcom,smp2p-adsp"
LOADER = "/soc/qcom,msm-adsp-loader"
CHANNEL = "PMIC_RTR_ADSP_APPS"
FIRMWARE = ("adsp.mdt", "adsp_dtb.mdt")


def route(t):
    def strings(path, key):
        return t.strings(t.node(path), key)

    endpoint = EDGE + "/qcom,pmic_glink_rpmsg"
    ucsi = PMIC + "/qcom,ucsi"
    require(all(t.status(path) in (["ok"], ["okay"]) for path in
                (ADSP, EDGE, endpoint, PMIC, ucsi, IPCC, SMP, LOADER)), "inactive ADSP route")
    require(strings(ucsi, "compatible") == ["qcom,ucsi-glink"] and
            strings(PMIC, "qcom,pmic-glink-channel") == [CHANNEL] and
            strings(PMIC, "qcom,subsys-name") == strings(EDGE, "qcom,glink-label") == ["lpass"] and
            strings(EDGE, "transport") == ["smem"] and
            [t.path(n) for n in t.nodes() if CHANNEL in t.strings(n, "qcom,glink-channels")] == [endpoint],
            "ambiguous PMIC channel")
    require(strings(ADSP, "compatible") == ["qcom,pineapple-adsp-pas"] and
            strings(LOADER, "compatible") == ["qcom,adsp-loader"] and
            t.resolve(LOADER, "qcom,rproc-handle", 1) == [ADSP] and
            t.resolve(PMIC, "depends-on-supply", 1) == [IPCC], "changed ADSP provider")
    ref, = t.cells(t.node(IPCC), "phandle")
    for path, signal in ((EDGE, 0), (SMP, 2)):
        require(t.resolve(path, "interrupt-parent", 1) == [IPCC] and
                t.cells(t.node(path), "mboxes") == [ref, 3, signal], "wrong IPCC route")
    return dict(channel=CHANNEL, transport="smem", subsystem="lpass", endpoint=endpoint)


def check_order(core, modules, early, extra):
    require(len(early) == 65 and len(extra) == 16 and
            set(extra).intersection(CONTROLLER) == set(CONTROLLER[:2]), "wrong stage boundary")
    loaded = set()
    for name in early + extra:
        key = name.replace("-", "_")
        require(key in modules and key not in loaded and "ufs" not in key, "invalid dependency")
        loaded.add(key)
        refs = compare(core, modules, loaded)
        require(not refs["errors"], "unresolved dependency at " + name)
    return refs["matching_references"]


def reservations(t):
    regions = t.resolve(ADSP, "memory-region", 2)
    result = {}
    for path in regions:
        high, base, upper, size = t.cells(t.node(path), "reg")
        require(high == upper == 0 and size, "unexpected ADSP address cells")
        result[path] = [base, size]
    require(result == {"/reserved-memory/adspslpi_region@9df00000": [0x9df00000, 86507520],
                       "/reserved-memory/q6_adsp_dtb_region@9de80000": [0x9de80000, 524288]},
            "changed ADSP reservations")
    return result


def audit_route(core, modules, early):
    board = merged_board(record("boot-path"))
    info = route(board)
    refs = check_order(core, modules, early, EXTRA)
    for owner, symbol in (("adsp_loader_dlkm", "rproc_boot"), ("qcom_q6v5_pas", "qcom_add_glink_subdev"),
                          ("rproc_qcom_common", "qcom_glink_smem_register")):
        require(symbol in modules[owner]["required"], "missing ADSP import " + symbol)
    vendor = Path("/vendor_boot.img").read_bytes()
    raw = subprocess.check_output(["lz4", "-dc"], input=vendor[4096:4096+int.from_bytes(vendor[24:28], "little")])
    names = subprocess.check_output(["bsdtar", "-tf", "-"], input=raw).decode().splitlines()
    require(names and not {Path(x).name for x in names}.intersection(FIRMWARE), "reassess ADSP firmware")
    Path("adsp_files.h").write_text("static const char *const adsp_files[] = {\n" +
                                    "".join(f'    "/lib/modules/{m}.ko",\n' for m in EXTRA) + "};\n")
    return dict(route=info, reservations=reservations(board), additions=EXTRA, matching_references=refs, missing_in_vendor_ramdisk=FIRMWARE)


def run():
    measured = record("usb-suppliers")
    report = prepare(measured=measured, adsp=True)["adsp"]
    exit_info = observe(command() + ["-kernel", "/target/Image", "-initrd", "test.initrd",
                                     "-serial", "file:console", "-append", "console=ttyAMA0 ro panic=1 CASE=wait-board"])
    log = Path("console").read_text(errors="replace")
    check_start(log)
    evidence = validate(log, "target", "wait-board", measured=measured, adsp=True)
    report.update(exit_info, loaded=log.count("PHY /lib/modules/"), missing_checks=log.count("WAIT "),
                  result=evidence["result"], diagnostics=Counter(evidence["diagnostics"]),
                  adsp_started=False, physical_usb_verified=False, native_boot_verified=False)
    Path("report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    run()
