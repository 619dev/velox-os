# SPDX-License-Identifier: AGPL-3.0-only
"""Static checks on the exact PJD110 diagnostic. Never load the inspected modules."""
import gzip
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from builtin.check import digest
from device import require
from target.panel_candidate import check_program, key_program, profile, rebind_program
from target.usb_entry import record
from usb_report import module

STORAGE = re.compile(r"^(?:__)?(?:vfs_|filp_|kernel_(?:read|write)|blk|bio_|submit_bio|nvmem_|"
                     r"pstore|efivar|ufs|scsi|mmc_|mtd_|ubi_|rpmb|kallsyms|request_module|"
                     r"call_usermodehelper|bdev_|file_open_root|io_uring|ksys_(?:open|write)|"
                     r"get_device_by_path|sync_filesystem|generic_file_write)")
WATCH = {"panic", "pm_power_off", "register_restart_handler", "qcom_scm_io_writel",
         "qseecom_send_command", "request_firmware", "request_firmware_into_buf", "request_firmware_nowait",
         "regmap_write", "rpmh_write", "mipi_dsi_dcs_write", "qcom_scm_assign_mem"}


def verify_table(raw, segments, paths, *, gpio=False):
    require(len(paths) == len(set(paths)) == (68 if gpio else 65) and paths[-1] == "/panel.ko" and
            all(re.fullmatch(r"/lib/modules/[\w.-]+\.ko", p) for p in paths[:-1]),
            "wrong panel path list")
    addresses = []
    for path in paths:
        key = path.encode("ascii")+b"\0"
        require(raw.count(key) == 1, "ambiguous PID 1 module path")
        offset = raw.index(key)
        matches = [base+offset-start for start, length, base in segments
                   if start <= offset and offset+len(key) <= start+length]
        require(len(matches) == 1, "unmapped module path")
        addresses.append(matches[0])
    table = struct.pack(f"<{len(paths)}Q", *addresses)
    require(raw.count(table) == 1 and any(start <= raw.index(table) and
            raw.index(table)+len(table) <= start+length for start, length, _ in segments),
            "unexpected PID 1 module sequence")


def inspect_imports(symbols):
    require(not any(STORAGE.match(s) for s in symbols), "storage or dynamic loading API needs review")
    return sorted(WATCH.intersection(symbols))


def call_sites(disassembly):
    current = None
    calls = {}
    for line in disassembly.splitlines():
        symbol = re.fullmatch(r"[0-9a-f]+ <([^>]+)>:", line)
        if symbol:
            current = symbol[1]
        elif current:
            call = re.search(r"\bbl\s+0x[0-9a-f]+ <(\w+)>", line) or re.search(
                r"R_AARCH64_(?:CALL26|JUMP26)\s+(\w+)$", line)
            if call:
                calls.setdefault(current, []).append(call[1])
    return calls


def gpio_effects(parent, pins):
    pmic = call_sites(parent)
    gpio = call_sites(pins)
    require("devm_of_platform_populate" in pmic.get("pmic_spmi_probe", []) and
            "gpiochip_add_data_with_key" in gpio.get("pmic_gpio_probe", []),
            "unexpected PMIC child enumeration")
    writes = {k: v.count("regmap_write") for k, v in gpio.items() if "regmap_write" in v}
    require(writes == {"pmic_gpio_set_mux": 5, "pmic_gpio_write": 1, "pmic_gpio_config_set": 8},
            "review GPIO register accesses")
    return dict(pmic_child_population=True, direct_regmap_write_sites=writes,
                register_changes_possible=True)


def shutdown(disassembly):
    calls = call_sites(disassembly)
    require("msm_lastclose" in calls.get("msm_pdev_shutdown", []), "changed DRM shutdown")
    close = calls.get("msm_lastclose", [])
    waits = {key: close.count(key) for key in ("del_timer_sync", "__flush_workqueue", "kthread_flush_worker")}
    require(all(waits.values()) and "drm_client_modeset_commit_locked" in close, "changed last close")
    panics = sorted(name for name, refs in calls.items() if "panic" in refs)
    require(panics == ["_sde_dump_array", "sde_dbg_ctrl"], "unexpected display panic sites")
    return dict(shutdown_calls_lastclose=True, lastclose_wait_sites=waits,
                modeset_possible=True, panic_callers=panics, bounded_shutdown_verified=False)


def key_profile(codes, config, sequence):
    require(codes == {"vol_up": [114], "resin": [115], "pwrkey": [116]}, "different key mapping")
    require({"CONFIG_KEYBOARD_GPIO=y", "CONFIG_INPUT_PM8941_PWRKEY=m",
             "CONFIG_POWER_RESET_QCOM_PON=m"} <= set(config.splitlines()), "different key drivers")
    require(not {"pm8941_pwrkey", "qcom_pon"}.intersection(sequence), "power-key driver added")
    return dict(gpio_volume_down=114, pmic_volume_up=115, pmic_power=116,
                power_key_modules_loaded=False, hardware_long_press_verified=False)


def keys(payload, paths, sequence):
    from target.fixture import merged_board
    t = merged_board(record("boot-path"))
    base = "/soc/qcom,spmi@c42d000/qcom,pmk8550@0/pon_hlos@1300"
    codes = {}
    for name, path, compatible, driver in (
        ("vol_up", "/soc/gpio_keys/vol_up", "gpio-keys", None),
        ("resin", base+"/resin", "qcom,pmk8350-resin", "pm8941_pwrkey"),
        ("pwrkey", base+"/pwrkey", "qcom,pmk8350-pwrkey", "pm8941_pwrkey")):
        owner = path if driver else path.rsplit("/", 1)[0]
        require(compatible in t.strings(t.node(owner), "compatible"), "different key node")
        if driver:
            require(compatible.encode()+b"\0" in paths[driver].read_bytes(), "missing key match")
        codes[name] = t.cells(t.node(path), "linux,code")
    config = payload.split(b"IKCFG_ST", 1)[1].split(b"IKCFG_ED", 1)[0]
    config = gzip.decompress(config).decode()
    result = key_profile(codes, config, sequence)
    if "pinctrl_spmi_gpio" in sequence:
        from target.panel_gpio import check_links, route
        check_links(record("panel-key-links"))
        result["crdroid_route_matches"] = True
        result["route"] = route(t, lambda k: paths[k].read_bytes(), config)
        result["effects"] = gpio_effects(*(subprocess.check_output(
            ["llvm-objdump-19", "-dr", paths[k]], text=True) for k in ("qcom_spmi_pmic", "pinctrl_spmi_gpio")))
    return result


def inspect(*, key_enabled=False, rebind=False, retained=False):
    from elftools.elf.elffile import ELFFile
    base, _ = profile(key_enabled, rebind, retained)
    report = record(base+"-candidate")
    payload = Path("/candidate").read_bytes()
    vendor = Path("/vendor_boot.img").read_bytes()
    require(digest(payload) == report["transport"]["untagged_sha256"] and
            digest(vendor) == record("receipt")["partitions"]["vendor_boot"]["sha256"],
            "unreviewed candidate or vendor")
    info = report["embedded"]
    start = 4096+info["kernel_offset"]
    archive = gzip.decompress(payload[start:start+info["compressed_bytes"]])
    require(digest(archive) == info["archive_sha256"], "archive mismatch")
    subprocess.run(["bsdtar", "-xf", "-", "panel.ko", "velox-init"], input=archive, check=True)
    length = int.from_bytes(vendor[24:28], "little")
    ram = subprocess.check_output(["lz4", "-dc"], input=vendor[4096:4096+length])
    subprocess.run(["bsdtar", "-xf", "-", "lib/modules/*.ko"], input=ram, check=True)
    init = Path("velox-init").read_bytes()
    check_program(init)
    key_program(init, key_enabled)
    rebind_program(init, rebind)
    require(digest(init) == info["pid1_sha256"] and digest(Path("panel.ko").read_bytes()) ==
            info["module_sha256"], "wrong embedded files")
    if retained:
        from target.retain_splash import check_embedded
        check_embedded(Path("panel.ko").read_bytes(), record("panel-retained-lab"))
        require(report["retain_splash"] is True and info["pid1_sha256"] ==
                record("panel-rebind-candidate")["embedded"]["pid1_sha256"], "changed guarded entry")
    paths = {}
    for path in Path("lib/modules").glob("*.ko"):
        key = module(path.name)
        require(key not in paths and not path.is_symlink(), "ambiguous vendor module")
        paths[key] = path
    paths["msm_drm"] = Path("panel.ko")
    sequence = record("panel-suppliers")["load_order"]
    if key_enabled:
        from target.panel_gpio import sequence as with_gpio
        sequence = with_gpio(sequence)
    with Path("velox-init").open("rb") as stream:
        segments = [(s["p_offset"], s["p_filesz"], s["p_vaddr"]) for s in ELFFile(stream).iter_segments()
                    if s["p_type"] == "PT_LOAD"]
    verify_table(init, segments, ["/"+str(paths[key]) for key in sequence], gpio=key_enabled)
    watched, total = {}, 0
    for key in sequence:
        path = paths[key]
        symbols = subprocess.check_output(["llvm-nm-19", "-uj", path], text=True).split()
        require(symbols and b"/dev/block/" not in path.read_bytes(), "empty imports or block path")
        if retained and key == "msm_drm":
            require("memblock_free" not in symbols, "release import in bundled driver")
        total += len(symbols)
        hits = inspect_imports(symbols)
        if hits:
            watched[key] = hits
    require("pm_power_off" in watched["pinctrl_msm"] and
            b"ps_hold\0" not in paths["pinctrl_pineapple"].read_bytes(), "review poweroff provider")
    disassembly = subprocess.check_output(["llvm-objdump-19", "-dr", "panel.ko"], text=True)
    result = dict(kernel_sha256=report["kernel_sha256"], module_table_verified=True,
                keys=keys(payload, paths, sequence), modules=len(sequence), undefined_references=total, watched_imports=watched,
                matched_storage_imports=0, pineapple_ps_hold_literal=False, display=shutdown(disassembly),
                persistent_write_ruled_out=False, native_boot_verified=False)

    if retained:
        result.update(retained_module_verified=True, memblock_free_imported=False)
    return result


if __name__ == "__main__":
    require(sys.argv[1:] in ([], ["--key"], ["--rebind"], ["--retained"]), "unknown candidate profile")
    retained = sys.argv[1:] == ["--retained"]
    result = inspect(key_enabled=len(sys.argv) == 2, rebind=retained or sys.argv[1:] == ["--rebind"], retained=retained)
    print(json.dumps(result, sort_keys=True, indent=2))
