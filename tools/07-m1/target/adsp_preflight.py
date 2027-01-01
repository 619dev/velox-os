# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise only the supplier stage preceding ADSP discovery. No PAS or loader."""
import json
from pathlib import Path
import subprocess

from builtin.check import digest
from device import require
from ram.package import archive
from target import poweroff
from target.adsp_route import ADSP, EXTRA, IPCC, SMP, route
from target.fixture import merged_board
from target.interfaces import compare, inventory, kernel_exports
from target.panel_deps import closure
from target.phy import CONTROLLER, MODULES, PROVIDERS, SUPPLIERS
from target.stages import measured_plan, plan
from target.usb_entry import record

RSC = "/soc/rsc@17a00000"
DRV = RSC+"/drv@2"
XO = DRV+"/clock-controller"
QMP = "/soc/power-controller@c300000"
PDC = "/soc/interrupt-controller@b220000"
SMEM = "/reserved-memory/smem_region@81d00000"
NOC = ["/soc/interconnect@"+x for x in ("7430000", "1", "1700000")]
VOTERS = [DRV+"/bcm_voter", "/soc/rsc@af20000/drv@0/bcm_voter",
          *[f"/soc/rsc@add9000/drv@{i}/bcm_voter" for i in range(3)],
          "/soc/bcm_voter@0", "/soc/bcm_voter@1"]
RAILS = {"cx": DRV+"/rpmh-regulator-lcxlvl/regulator-pm-v6d-s4-level",
         "mx": DRV+"/rpmh-regulator-lmxlvl/regulator-pm-v6d-l2-level"}
# Driver names are checked against registrations on virt, bindings require hardware.
LINKS = {
    "ipcc": (IPCC, "qcom-ipcc", "qcom_ipcc"),
    "smp2p": (SMP, "qcom_smp2p", "smp2p"),
    "pdc": (PDC, "qcom_pdc", "qcom_pdc"),
    "hwlock": ("/soc/hwlock", "qcom_hwspinlock", "qcom_hwspinlock"),
    "smem": (SMEM, "qcom-smem", "smem"),
    "scm": ("/firmware/qcom_scm", "qcom_scm", "qcom_scm"),
    "qmp": (QMP, "qcom_aoss_qmp", "qcom_aoss"),
    "xo": (XO, "clk-rpmh", "clk_rpmh"),
    "cmd_db": ("/reserved-memory/aop_cmd_db_region@81c60000", "cmd-db", "cmd_db"),
    **{f"rsc{i}": (p, "rpmh", "qcom_rpmh") for i, p in
       enumerate((RSC, "/soc/rsc@af20000", "/soc/rsc@add9000"))},
    **{f"icc{i}": (p, "qnoc-pineapple", "qnoc_pineapple") for i, p in enumerate(NOC)},
    **{f"voter{i}": (p, "bcm_voter", "icc_bcm_voter") for i, p in enumerate(VOTERS)},
    **{k: (p.rsplit("/", 1)[0], "qcom,rpmh-regulator", "rpmh_regulator") for k, p in RAILS.items()},
}


def validate_tree(t):
    route(t)
    n = t.node(ADSP)

    def ref(path):
        value, = t.cells(t.node(path), "phandle")
        return value

    for path, _, _ in LINKS.values():
        require(t.status(path) in (["ok"], ["okay"]), "disabled ADSP supplier")
    require(t.strings(n, "reg-names") == list(RAILS) and
            all(t.resolve(ADSP, k+"-supply", 1) == [p] and t.status(p) == ["okay"]
                for k, p in RAILS.items()), "changed ADSP supplies")
    require(t.strings(n, "clock-names") == ["xo"] and t.cells(n, "clocks") == [ref(XO), 0]
            and t.cells(t.node(XO), "#clock-cells") == [1] and
            t.cells(t.node(NOC[2]), "clocks") == [ref(XO), 12], "wrong XO or interconnect clock")
    require(t.resolve(ADSP, "qcom,qmp", 1) == [QMP] and t.prop(n, "qcom,signal-aop") == b""
            and t.resolve(QMP, "interrupt-parent", 1) == [IPCC] and
            t.cells(t.node(QMP), "mboxes") == [ref(IPCC), 0, 0] and
            t.cells(t.node(QMP), "interrupts") == [0, 0, 1], "changed AOSS mailbox")
    require(t.strings(n, "interconnect-names") == ["rproc_ddr", "crypto_ddr"] and
            t.cells(n, "interconnects") == [ref(NOC[0]), 43, ref(NOC[1]), 512,
                                             ref(NOC[2]), 41, ref(NOC[1]), 512] and
            all(t.cells(t.node(p), "#interconnect-cells") == [1] for p in NOC) and
            t.resolve(NOC[1], "qcom,bcm-voters", 7) == VOTERS and
            all(t.resolve(p, "qcom,bcm-voters", 1) == VOTERS[:1] for p in NOC[::2]),
            "different DDR path")
    irq = ref(SMP+"/slave-kernel")
    require(t.strings(n, "interrupt-names") == ["wdog", "fatal", "handover", "ready", "stop-ack"]
            and t.cells(n, "interrupts-extended") == [ref(PDC), 6, 1, irq, 0, 0, irq, 2, 0,
                                                       irq, 1, 0, irq, 3, 0]
            and t.strings(n, "qcom,smem-state-names") == ["stop"]
            and t.cells(n, "qcom,smem-states") == [ref(SMP+"/master-kernel"), 0]
            and t.cells(t.node(SMEM), "hwlocks") == [ref("/soc/hwlock"), 3],
            "wrong ADSP interrupt or stop signal")


def sequence(core, modules, early):
    roots = {owner for _, _, owner in LINKS.values()}
    needed = set().union(*(closure(modules, core, root=k)[0] for k in roots))
    names = [s for s in early+EXTRA if s.replace("-", "_") in needed]
    require(len(names) == len(needed) == 34 and
            not needed.intersection({"qcom_q6v5_pas", "adsp_loader_dlkm", "pmic_glink", "ucsi_glink",
                                     "oplus_chg_v2", "dwc3_msm", "ufs_qcom"}), "unexpected ADSP stage")
    # QMP uses IPCC both for inbound interrupts and for the mailbox.
    names.remove("qcom-ipcc")
    names.insert(names.index("qcom_aoss"), "qcom-ipcc")
    loaded = set()
    for name in names:
        loaded.add(name.replace("-", "_"))
        refs = compare(core, modules, loaded)
        require(not refs["errors"], "unresolved import at "+name)
    require(loaded == needed, "missing supplier module")
    return names, refs["matching_references"]


def header(names):
    dt = "/sys/firmware/devicetree/base"
    drivers = "/sys/bus/platform/drivers/"
    def rows(values):
        return "{\n"+",\n".join("{"+", ".join(map(json.dumps, row))+"}" for row in values)+"\n};\n"
    return ("static const char *const files[] = {"+",".join(json.dumps("/lib/modules/"+x+".ko")
            for x in names)+"};\nstatic const struct link_check providers[] = "+
            rows((key, drivers+d, dt+p, "/sys/module/"+m) for key, (p, d, m) in LINKS.items())+
            "static const struct rail_check rails[] = "+rows((dt+p, dt+LINKS[k][0],
            drivers+LINKS[k][1], "/sys/module/"+LINKS[k][2]) for k, p in RAILS.items()))


def run():
    target = record("strict-target")
    ram = Path("/target/normal.initrd").read_bytes()
    require(digest(ram) == target["external_initrd_sha256"] and
            digest(Path("/target/Image").read_bytes()) == target["kernel_sha256"], "wrong strict target")
    modules, _ = inventory(Path("/vendor_boot.img").read_bytes())
    core = kernel_exports(Path("/target/vmlinux.symvers").read_text())
    validate_tree(merged_board(record("boot-path")))
    early = measured_plan(plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER), record("usb-suppliers"))
    names, refs = sequence(core, modules, early)
    Path("suppliers.h").write_text(header(names))
    subprocess.run(["gcc", "-I/board", "-I/proof", "-Os", "-static", "-s", "-Wall", "-Wextra", "-Werror",
                    str(Path(__file__).with_suffix(".c")), "-o", "probe"], check=True)
    Path("test.initrd").write_bytes(archive(Path("probe").read_bytes(), overlay=True)+ram)
    result = poweroff.observe(poweroff.command()+["-kernel", "/target/Image", "-initrd", "test.initrd",
                              "-append", "console=ttyAMA0 ro panic=1", "-serial", "file:console"])
    text = Path("console").read_text(errors="replace")
    poweroff.check_start(text)
    verify(text, names)
    report = dict(result, order=names, references=refs, checks=LINKS, rails=RAILS,
                  virtual_hardware=True, physical_binding_verified=False, adsp_started=False,
                  usb_verified=False, native_boot_verified=False, btf_mismatch="BTF mismatch" in text)
    Path("report.json").write_text(json.dumps(report, indent=2)+"\n")


def verify(text, names):
    require(not any(x in text for x in ("BUG:", "Oops:", "WARNING:", "Kernel panic", "Unknown symbol")),
            "ADSP preflight kernel error")
    events = [s for s in text.splitlines() if s.startswith(("PHY ", "VXPRE "))]
    expected = [f"PHY /lib/modules/{x}.ko errno=0" for x in names]
    expected += ["VXPRE missing "+k for k in LINKS] + ["VXPRE rails 0", "VXPRE stop"]
    require(events == expected, "unexpected supplier events")


if __name__ == "__main__":
    run()
