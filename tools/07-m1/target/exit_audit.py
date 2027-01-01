# SPDX-License-Identifier: AGPL-3.0-only
"""Inspect registered module callbacks and static references without loading code."""
import json
from pathlib import Path

from builtin.check import digest
from device import require
from rehearse import record
from target.interfaces import compare, inspect_module, inventory, kernel_exports


REMOVE = {"ucsi_glink": "ucsi_remove", "dwc3_msm": "dwc3_msm_remove",
          "wcd_usbss_i2c": "wcd_usbss_remove", "adsp_loader_dlkm": "adsp_loader_remove"}
WATCH = {"rproc_shutdown", "ucsi_unregister", "ucsi_destroy", "pmic_glink_unregister_client",
         "cancel_work_sync", "cancel_delayed_work_sync", "kthread_stop", "unregister_ucsi_glink_notifier",
         "unregister_chg_glink_notifier", "usb_role_switch_unregister", "of_platform_depopulate",
         "destroy_workqueue", "platform_driver_unregister", "i2c_del_driver"}


def call_sites(elf, function):
    # Direct CALL26/JUMP26 relocations in address order. Branches may skip them.
    table = elf.get_section_by_name(".symtab")
    matches = table.get_symbol_by_name(function)
    require(matches and len(matches) == 1 and matches[0]["st_info"]["type"] == "STT_FUNC",
            "missing or ambiguous removal routine")
    fn = matches[0]
    begin, end = fn["st_value"], fn["st_value"] + fn["st_size"]
    sites = []
    for section in elf.iter_sections():
        if section["sh_type"] != "SHT_RELA" or section["sh_info"] != fn["st_shndx"]:
            continue
        symbols = elf.get_section(section["sh_link"])
        for r in section.iter_relocations():
            off = r["r_offset"]
            if begin <= off < end and r["r_info_type"] in (282, 283):
                name = symbols.get_symbol(r["r_info_sym"]).name
                if name in WATCH:
                    require(not r["r_addend"], "unexpected driver call offset")
                    sites.append((off, name))
    require(sites, "no observed teardown calls")
    return [name for _, name in sorted(sites)]


def callbacks(path):
    from elftools.elf.elffile import ELFFile
    with path.open("rb") as src:
        elf = ELFFile(src)
        rel = elf.get_section_by_name(".rela.gnu.linkonce.this_module")
        desc = elf.get_section_by_name(".gnu.linkonce.this_module")
        require(desc and not any(desc.data()[368:376]+desc.data()[984:992])
                and desc.data_size >= 992, "unexpected module descriptor")
        hooks = set()
        if rel:
            symbols = elf.get_section(rel["sh_link"])
            require(elf.get_section(rel["sh_info"]).name == desc.name, "unexpected relocation target")
            for r in rel.iter_relocations():
                sym = symbols.get_symbol(r["r_info_sym"])
                require(r["r_info_type"] == 257 and r["r_addend"] == 0 and
                        sym["st_info"]["type"] == "STT_FUNC" and sym["st_shndx"] != "SHN_UNDEF"
                        and (r["r_offset"], sym.name) in ((368, "init_module"), (984, "cleanup_module"))
                        and sym.name not in hooks, "unexpected module callback")
                hooks.add(sym.name)
        result = dict(init="init_module" in hooks, exit="cleanup_module" in hooks)
        key = path.stem.replace("-", "_")
        if key in REMOVE:
            result["direct_calls"] = {fn: call_sites(elf, fn) for fn in ("cleanup_module", REMOVE[key])}
        return result


def analyze(order, modules):
    providers = {}
    users = {k: [] for k in order}
    for name in order:
        for symbol in modules[name]["exported"]:
            require(symbol not in providers, "duplicate module export")
            providers[symbol] = name
    seen = set()
    for name in order:
        for dep in sorted({providers[k] for k in modules[name]["required"] if k in providers}):
            require(dep in seen, "module provider loaded too late")
            users[dep].append(name)
        seen.add(name)
    permanent = [k for k in order if modules[k]["init"] and not modules[k]["exit"]]
    retained = set(permanent)
    for name in reversed(order):
        if retained.intersection(users[name]):
            retained.add(name)
    return permanent, sorted(retained), users


def run():
    config = Path("/strict/derived.config").read_bytes()
    require(digest(config) == record("strict-target")["config_sha256"] and
            b"CONFIG_MODULE_UNLOAD=y" in config.splitlines() and
            b"# CONFIG_MODULE_FORCE_UNLOAD is not set" in config.splitlines(), "wrong module policy")
    names = [k.replace("-", "_") for k in record("adsp-usb")["order"]]
    require(len(set(names)) == len(names) == 91 and names[80] == "adsp_loader_dlkm", "wrong stages")

    def inspect(path):
        info = inspect_module(path)
        if path.stem.replace("-", "_") in names:
            info.update(callbacks(path))
        return info

    modules, _ = inventory(Path("/vendor_boot.img").read_bytes(), inspect=inspect)
    core = kernel_exports(Path("/strict/vmlinux.symvers").read_text())
    refs = compare(core, modules, names)
    require(not refs["errors"] and refs["matching_references"] == record("adsp-usb")["references"],
            "different vendor module set")
    permanent, retained, users = analyze(names, modules)
    focus = ["pmic_glink", "ucsi_glink", names[80], *names[81:]]
    details = {k: dict(init=modules[k]["init"], exit=modules[k]["exit"], users=users[k]) for k in focus}
    for name in REMOVE:
        details[name]["direct_calls"] = modules[name]["direct_calls"]
    report = dict(modules=len(names), no_exit_after_init=permanent, retained_by_symbol_or_init=retained,
                  drivers=details, runtime_removal_verified=False, adsp_stop_verified=False)
    Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    run()
