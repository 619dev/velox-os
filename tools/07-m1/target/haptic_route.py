# SPDX-License-Identifier: AGPL-3.0-only
"""Inspect OTA haptic prerequisites without inserting any vendor module."""
import json
from pathlib import Path

from builtin.check import digest
from device import require
from haptic_links import HAP, PMIC, SDAM
from target.fixture import merged_board
from target.interfaces import inventory, kernel_exports
from target.panel_deps import closure
from target.usb_entry import record


def route(t):
    for path, compat in ((PMIC, "qcom,spmi-pmic"), (HAP, "qcom,hv-haptics"), (SDAM, "qcom,spmi-sdam")):
        require(t.status(path) == ["okay"] and compat in t.strings(t.node(path), "compatible"),
                "wrong PMIC haptic route")
    n = t.node(HAP)
    require(t.resolve(HAP, "nvmem", 1) == [SDAM] and t.strings(n, "nvmem-names") == ["hap_cfg_sdam"]
            and t.prop(n, "nvmem-cells") is None and t.prop(n, "qcom,cal-data-restore") == b""
            and t.cells(n, "qcom,vibrator-type") == [9999] and t.cells(n, "qcom,lra-period-us") == [7692],
            "different haptic configuration")
    result = {}
    for kind in ("effect", "primitive"):
        ids = sorted(x for node in t.nodes() if t.path(node).rsplit("/", 1)[0] == HAP
                     for x in t.cells(node, "qcom,"+kind+"-id"))
        require(ids and len(set(ids)) == len(ids), "missing or ambiguous effects")
        result[kind+"_ids"] = ids
    return dict(result, vibrator_type=9999, period_us=7692, config_sdam=SDAM, pmic=PMIC,
                separate_brake_cell=False)


def audit(modules, core, normal):
    name = "qcom_hv_haptics"
    group, refs = closure(modules, core, root=name)
    charger, _ = closure(modules, core, root="oplus_chg_v2")
    imports = modules[name]["required"]
    for symbol in ("register_hboost_event_notifier", "unregister_hboost_event_notifier"):
        require(symbol in imports and imports[symbol] == modules["oplus_chg_v2"]["exported"].get(symbol),
                "different boost provider")
    require({"input_ff_create", "regmap_bulk_write", "nvmem_device_write", "nvmem_cell_write"} <= imports.keys()
            and charger < group and group-charger == {name, "haptic_feedback"} and name not in normal,
            "different haptic dependencies")
    return dict(symbol_closure=sorted(group), references=refs, charger_closure_count=len(charger),
                boost_provider="oplus_chg_v2", normal_vendor_list=False, nvmem_write_imports=True,
                physical_playback_verified=False, driver_loaded=False, native_boot_verified=False)


def inspect():
    target = record("strict-target")
    config = Path("/strict/derived.config").read_bytes()
    require(digest(config) == target["config_sha256"] and
            {b"CONFIG_INPUT_EVDEV=y", b"CONFIG_INPUT_UINPUT=y", b"CONFIG_INPUT_QCOM_HV_HAPTICS=m"}
            <= set(config.splitlines()), "different input build")
    modules, sets = inventory(Path("/vendor_boot.img").read_bytes())
    core = kernel_exports(Path("/strict/vmlinux.symvers").read_text())
    return dict(audit(modules, core, sets["normal"]), route=route(merged_board(record("boot-path"))))


if __name__ == "__main__":
    print(json.dumps(inspect(), indent=2, sort_keys=True))
