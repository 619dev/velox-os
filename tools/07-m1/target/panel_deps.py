# SPDX-License-Identifier: AGPL-3.0-only
"""Match panel module imports against the target kernel and pinned OTA peer exports."""
import json
from pathlib import Path
import sys

from device import require
from target.interfaces import compare, inspect_module, inventory, kernel_exports


def prepare():
    modules, _ = inventory(Path("/vendor_boot.img").read_bytes())
    with Path("/tmp/peers.symvers").open("w") as out:
        for name, info in modules.items():
            if name == "msm_drm":
                continue
            for symbol, crc in info["exported"].items():
                print(f"0x{crc:08x}", symbol, "vendor/"+name, "EXPORT_SYMBOL_GPL", "", sep="\t", file=out)
    Path("/tmp/panel.json").write_text(json.dumps(modules))


BLOCKED = {"dwc3_msm", "wcd_usbss_i2c", "oplus_chg_v2", "ufs_qcom", "altmode_glink", "msm_ext_display"}


def closure(modules, core, *, root="msm_drm"):
    providers = {}
    for key, mod in modules.items():
        for symbol in mod["exported"]:
            providers.setdefault(symbol, []).append(key)
    seen = set()
    pending = [root]
    while pending:
        key = pending.pop()
        if key in seen:
            continue
        seen.add(key)
        for symbol in modules[key]["required"]:
            peers = providers.get(symbol, [])
            require(len(peers) + int(symbol in core) == 1, "unresolved or ambiguous import " + symbol)
            if peers:
                pending.append(peers[0])
    audit = compare(core, modules, seen)
    require(not audit["affected_modules"], "version mismatch in module dependencies")
    return seen, audit["matching_references"]


def project_provider(modules):
    for consumer, symbol, owner in (("msm_drm", "is_project", "oplus_bsp_boot_projectinfo"),
                                    ("oplus_bsp_boot_projectinfo", "qcom_smem_get", "smem")):
        need = modules[consumer]["required"].get(symbol)
        require(need is not None and modules[owner]["exported"].get(symbol) == need,
                "unexpected display project source")


def verify(path):
    from builtin.check import digest
    from target.fixture import merged_board
    from target.usb_entry import record
    from display_status import PANELS

    target = record("strict-target")
    require(digest(Path("/strict/Image").read_bytes()) == target["kernel_sha256"] and
            digest(Path("/strict/derived.config").read_bytes()) == target["config_sha256"],
            "different target build")
    core = kernel_exports(Path("/strict/vmlinux.symvers").read_text())
    modules = json.loads(Path("/tmp/panel.json").read_text())
    stock, _ = closure(modules, core)
    require({"dwc3_msm", "wcd_usbss_i2c", "oplus_chg_v2"} <= stock, "unexpected stock imports")
    old = modules["msm_drm"]
    panel = inspect_module(path)
    require(panel["vermagic"].split()[0] == target["release"], "different module release")
    require(panel["required"].items() <= old["required"].items(), "non-OTA interface")
    modules["msm_drm"] = panel
    project_provider(modules)
    built, refs = closure(modules, core)
    require(not (built & BLOCKED) and built < stock, "unexpected USB, storage or display dependencies")
    board = merged_board(record("boot-path"))
    from target.panel_modes import routes
    modes = routes(board, record("boot-path")["reported_project"])
    require(modes == record("panel-modes"), "different panel routing or timing IDs")
    node = "/soc/qcom,dsi-display-primary"
    default, = board.resolve(node, "qcom,dsi-default-panel", 1)
    measured = record("display-status")
    require(measured["cmdline_panel"] == measured["module_panel"] == "AA545_P3", "unexpected panel")
    selected = "/soc/qcom,mdss_mdp@ae00000/" + PANELS["AA545_P3"]
    require(default.endswith("/"+PANELS["VT_video"]) and board.status(selected) in (["ok"], ["okay"])
            and board.strings(board.node(selected), "qcom,mdss-dsi-panel-type") == ["dsi_cmd_mode"],
            "changed panel selection")
    timings = set()
    for n in board.nodes():
        if board.path(n).startswith(selected+"/") and board.prop(n, "qcom,mdss-dsi-panel-width"):
            width, = board.cells(n, "qcom,mdss-dsi-panel-width")
            height, = board.cells(n, "qcom,mdss-dsi-panel-height")
            require((width, height) == (1440, 3168) and board.strings(n, "qcom,compression-mode") == ["dsc"],
                    "unexpected timing")
            timings.update(board.cells(n, "qcom,mdss-dsi-panel-framerate"))
    require(timings == {60, 90, 120}, "different refresh rates")
    from elftools.elf.elffile import ELFFile
    with path.open("rb") as fp:
        elf = ELFFile(fp)
        funcs = {sym.name for sym in elf.get_section_by_name(".symtab").iter_symbols()
                 if sym["st_info"]["type"] == "STT_FUNC" and sym["st_shndx"] != "SHN_UNDEF"}
        require(b"dsi_display0" in elf.get_section_by_name(".modinfo").data(), "missing panel parameter")
    require({"dsi_display_dev_probe", "iris_lightup", "sde_kms_init"} <= funcs,
            "missing display code")
    return dict(module_sha256=digest(path.read_bytes()), panel="AA545_P3", default="VT_video", panel_type="dsi_cmd_mode", dsc=True,
                resolution=[1440, 3168], refresh_hz=sorted(timings), stock_module_count=len(stock),
                target_module_count=len(built), target_modules=sorted(built), references=refs,
                target_imports=len(panel["required"]), stock_imports=len(old["required"]),
                driver_loaded=False, display_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    else:
        require(sys.argv[1:] == ["verify"], "unknown stage")
        report = verify(Path("msm/msm_drm.ko"))
        Path("/proof/report.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
