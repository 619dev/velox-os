# SPDX-License-Identifier: AGPL-3.0-only
"""Insert only the internal display module closure on a diskless ARM64 virt guest."""
import json
import os
from pathlib import Path
import subprocess
import sys
from graphlib import TopologicalSorter

from builtin.check import digest
from device import require
from panel_args import patterns
from target.fixture import COMMAND
from target.interfaces import inspect_module, kernel_exports
from target.panel_deps import BLOCKED, prepare, verify
from target.usb_entry import record
from usb_report import module


def order(modules, names, core, *, suppliers=False):
    require("msm_drm" in names and not BLOCKED.intersection(names), "unexpected module set")
    owners = {}
    for key in sorted(names):
        for symbol in modules[key]["exported"]:
            require(symbol not in owners and symbol not in core, "ambiguous export")
            owners[symbol] = key
    graph = {}
    for key in sorted(names):
        imports = modules[key]["required"]
        require(all(s in core or s in owners for s in imports), "missing provider")
        graph[key] = sorted({owners[s] for s in imports if s in owners})
    if suppliers:
        require(not any("msm_drm" in deps for deps in graph.values()), "display dependency cycle")
        graph["msm_drm"] = sorted(set(names) - {"msm_drm"})
    sequence = list(TopologicalSorter(graph).static_order())
    require(sequence[-1] == "msm_drm", "unexpected final module")
    return sequence


REJECT = ("bare", "duplicate", "missing-secondary", "wrong-secondary", "secondary-alias")


def sample(modes, *, board=False):
    if board:
        return patterns(record("panel-live")["selectors"], modes)
    # Synthetic inputs, deliberately different to detect crossed routes.
    report = {
        "0": dict(panel="AA545_P3", param_matches=True, fields=["config1", "timing3"]),
        "1": dict(panel="AA545_P3_second", param_matches=True, fields=["config0", "timing4"]),
    }
    return patterns(report, modes)


def synthetic_primary(pattern):
    return pattern.replace("#"*16, "0123456789ABCDEF").replace("#"*8, "AB12cd34")


def options(primary, secondary):
    first = "msm_drm.dsi_display0=" + primary
    if not secondary:
        return {"selected": first, "unexpected-secondary": first + " msm_drm.dsi_display1=" + primary,
                "bad-sn": first.replace("89ABCDEF", "89ABCDEG"), "bad-id": first.replace("AB12cd34", "AB12cd3Z")}
    second = "msm_drm.dsi_display1=" + secondary
    pair = first + " " + second
    return {"selected": pair, "missing-provider": pair, "unbound": pair,
            "bare": first.split(":")[0] + " " + second, "duplicate": pair + " " + first,
            "missing-secondary": first, "wrong-secondary": first + " msm_drm.dsi_display1=" + primary,
            "secondary-alias": pair + " msm_drm.dsi-display1=" + secondary}


def validate(log, files, case, *, config_bytes=232, stock=False):
    require(case in ("unbound", "selected", "missing-provider", "no-config", "wrong-init", "driver-stall", *REJECT), "unknown panel test")
    require(not any(x in log for x in ("Kernel panic", "Oops:", "BUG:", "WARNING:",
            "Decoding failed", "disagrees about version", "CFI failure", "module verification failed",
            "oplus_chg_modules_init", "kernel_fw_update_init")), "kernel failure")
    expected = []
    if case == "selected":
        expected = ["VXPANEL load " + name + " 0" for name in files] + [
            "VXPANEL registered /sys/bus/platform/drivers/msm_drm",
            "VXPANEL registered /sys/bus/platform/drivers/msm-dsi-display",
            "VXPANEL matched port 0", "VXPANEL matched port 1", "VXPANEL no device"]
    elif case == "driver-stall":
        from target.entry_check import timeout_evidence
        require(files[10:11] == ["/lib/modules/gh_arm_drv.ko"], "changed stall target")
        expected = ["VXPANEL load " + name + " 0" for name in files[:10]] + [
            "VXPANEL driver timeout", "VXPANEL rejected"]
        timeout_evidence(log, "reboot: Power down", 10)
    elif case == "wrong-init":
        expected = ["VXPANEL invalid external init", "VXPANEL rejected"]
    elif case == "no-config":
        expected = ["VXPANEL load " + name + " 0" for name in files[:-2]] + [
            "VXPANEL load /iris_probe.ko 2", "VXPANEL rejected"]
    elif case == "unbound":
        require(files and files[-1] == "/panel.ko", "missing panel")
        expected = ["VXPANEL load " + name + " 0" for name in files[:-1]] + [
            "VXPANEL unbound pdc", "VXPANEL rejected"]
    elif case in REJECT:
        expected = ["VXPANEL invalid selection", "VXPANEL rejected"]
    else:
        expected = ["VXPANEL load /panel.ko 2", "VXPANEL rejected"]
    lines = [line for line in log.splitlines() if line.startswith("VXPANEL ")]
    require(lines == expected and ("Unknown symbol" in log) == (case == "missing-provider"),
            "wrong display sequence")
    release = "6.1.174-gf870a38a2536" if stock else "6.1.174-velox-target"
    entry = "/init" if stock else "/velox-init"
    sequence = [f"Linux version {release} ", "Machine model: linux,dummy-virt",
                f"Load bootconfig: {config_bytes} bytes", f"Run {entry} as init process",
                *expected, "reboot: Power down"]
    require(log.count(" as init process") == 1 and all(log.count(s) == 1 for s in sequence)
            and [log.index(s) for s in sequence] == sorted(log.index(s) for s in sequence),
            "incomplete or repeated virtual boot")
    return dict(loaded=sum(s.startswith("VXPANEL load ") and s.endswith(" 0") for s in lines),
                registered=sum(s.startswith("VXPANEL registered ") for s in lines),
                parameter_matched="VXPANEL matched port 0" in lines,
                secondary_matched="VXPANEL matched port 1" in lines,
                btf_mismatch=log.count("Kernel module BTF mismatch"),
                bpf_type_warnings=log.count("BPF: Type tags don't precede modifiers"),
                powered_down=True)


def iris_result(log, files, case, *, config_bytes=232):
    require(files[-2:] == ["/iris_probe.ko", "/panel.ko"], "probe must precede display")
    matched = [line[line.index("VXIRIS "):] for line in log.splitlines() if "VXIRIS " in line]
    if case in ("no-config", "wrong-init", "driver-stall", *REJECT):
        require(not matched, "unexpected firmware match")
    else:
        require(matched == [f"VXIRIS matched {i}" for i in range(6)], "incomplete firmware")
        require(log.index("VXPANEL load "+files[-3]+" 0") < log.index(matched[0]) and
                log.index(matched[-1]) < log.index("VXPANEL load /iris_probe.ko 0"), "wrong probe order")
    return dict(validate(log, files, case, config_bytes=config_bytes), firmware_matched=len(matched))


def run(*, suppliers=False, iris=False, retain=False, stock=False):
    prepare()
    panel = Path("/panel/msm_drm.ko")
    report = verify(panel)
    retained_candidate = os.environ.get("PANEL_RETAINED") == "1"
    if retained_candidate:
        require(not retain and suppliers and iris and all(os.environ.get(k) == "1" for k in
                ("EMBED_PANEL", "PANEL_BOARD_LAB", "PANEL_CANDIDATE", "PANEL_KEY_CANDIDATE", "PANEL_REBIND")),
                "incomplete retained candidate profile")
    require(report == record("panel-retained-build" if retain or retained_candidate else "panel-build"), "changed display build")
    modules = json.loads(Path("/tmp/panel.json").read_text())
    modules["msm_drm"] = inspect_module(panel)
    if retained_candidate:
        require("memblock_free" not in modules["msm_drm"]["required"] and
                report["module_sha256"] == record("panel-retained-lab")["module_sha256"],
                "unrehearsed display module")
    if retain:
        require(suppliers and not iris and os.environ.get("EMBED_PANEL") != "1"
                and "memblock_free" not in modules["msm_drm"]["required"], "unexpected release profile")
    core = kernel_exports(Path("/strict/vmlinux.symvers").read_text())
    sequence = order(modules, report["target_modules"], core)
    ram = Path("/strict/normal.initrd").read_bytes()
    require(digest(ram) == record("strict-target")["external_initrd_sha256"], "wrong vendor ramdisk")
    vendor = Path("/vendor_boot.img").read_bytes()
    size = int.from_bytes(vendor[24:28], "little")
    archive = subprocess.check_output(["lz4", "-dc"], input=vendor[4096:4096+size])
    bindings = ""
    if suppliers:
        from target.panel_resources import expand, prerequisites
        audit = expand(archive, panel, modules, core, sequence)
        Path("/proof/resources.json").write_text(json.dumps(audit, indent=2, sort_keys=True)+"\n")
        sequence = order(modules, sequence + audit["extra_modules"], core, suppliers=True)
        checks = prerequisites(audit["candidates"], record("crdroid-pins"), record("crdroid-bindings"))
        bindings = "#define CHECK_BINDINGS\nstatic const struct link_check required[] = {" + ",".join(
            "{" + ",".join(map(json.dumps, row)) + "}" for row in checks) + "};\n"
    listing = subprocess.check_output(["bsdtar", "-tf", "-"], input=archive).decode().splitlines()
    paths = {module(name): "/"+name for name in listing if name.startswith("lib/modules/") and name.endswith(".ko")}
    files = [paths[key] for key in sequence[:-1]] + ["/panel.ko"]
    board = os.environ.get("PANEL_BOARD_LAB") == "1"
    if iris:
        from target.iris import FILES, PANEL
        require(suppliers, "need display suppliers")
        if not board:
            files.insert(-1, "/iris_probe.ko")
    embedded = iris and os.environ.get("EMBED_PANEL") == "1"
    candidate = os.environ.get("PANEL_CANDIDATE") == "1"
    require(not candidate or board, "candidate requires board profile")
    if board:
        require((embedded or (stock and candidate)) and len(files) == 65 and sequence == record("panel-suppliers")["load_order"],
                "unexpected board profile")
        if os.environ.get("PANEL_KEY_CANDIDATE") == "1":
            from target.panel_gpio import route, sequence as with_gpio
            from target.fixture import merged_board
            from target.interfaces import compare

            def read(key):
                return subprocess.check_output(["bsdtar", "-xOf", "-", paths[key][1:]], input=archive)

            route(merged_board(record("boot-path")), read, Path("/strict/derived.config").read_text())
            sequence = with_gpio(sequence)
            require(not compare(core, modules, sequence)["affected_modules"], "GPIO module mismatch")
            available = set(core)
            for key in sequence:
                require(set(modules[key]["required"]) <= available, "GPIO provider ordered too late")
                available.update(modules[key]["exported"])
            files = [paths[key] for key in sequence[:-1]] + ["/panel.ko"]
        from panel_iris import header as iris_header
        bindings += iris_header(audit["candidates"], record("panel-iris-links"), panel.read_bytes())
        from target.panel_rails import header
        bindings += ("" if candidate else "#define SYNTHETIC_PANEL\n")
        bindings += header(audit)
    if embedded:
        size = record("modified-init")["init_bytes"]
        bindings += f"#define SPLIT_INIT_BYTES {size}\n"
    single = os.environ.get("PANEL_PRIMARY_ONLY") == "1"
    require(not single or (iris and not embedded), "unexpected module profile")
    primary, secondary = sample(record("panel-modes"), board=board or single)
    if single:
        primary = synthetic_primary(primary)
    args = "dsi_display0=" + primary + (" dsi_display1=" + secondary if secondary else "")
    Path("panel_order.h").write_text(bindings + '#define PRIMARY_VALUE ' + json.dumps(primary) + '\n'
            '#define SECONDARY_VALUE ' + json.dumps(secondary) + '\n'
            '#define PANEL_ARGS ' + json.dumps(args) + '\n'
            'static const char *const files[] = {' + ','.join(map(json.dumps, files)) + '};\n')
    frame = ["-DEMBED_FRAME", "-I/usr/include/libdrm",
             "/project/platform/oneplus12/ram/vkms_lab.c", "-ldrm"] if embedded else []
    source = "/project/platform/oneplus12/ram/panel_lab.c"
    if board:
        source = "/project/platform/oneplus12/ram/start.c"
        frame = ["-DVELOX_BOARD_PANEL_ENTRY", "-DVELOX_WAFFLE_PROBE", "-I/usr/include/libdrm", "-ldrm"]
    if os.environ.get("PANEL_KEY_LAB") == "1":
        require(board and not candidate, "key simulation requires virtual board")
        frame.append("-DVELOX_PANEL_STOP")
    if os.environ.get("PANEL_KEY_CANDIDATE") == "1":
        require(candidate, "physical key requires candidate profile")
        require(files[55:57] == ["/lib/modules/pinctrl-spmi-gpio.ko", "/lib/modules/clk-qcom.ko"],
                "unexpected early GPIO boundary")
        frame.append("-DVELOX_PANEL_STOP")
    if os.environ.get("PANEL_REBIND") == "1":
        require(candidate and "-DVELOX_PANEL_STOP" in frame and
                record("panel-position")["outputs"] == ["connected disabled", "connected enabled"] and
                record("vkms-rebind")["cloned_mode_crc_preserved"] is True and
                record("panel-sdk-position")["crdroid_position_used"] is True,
                "missing rebind rehearsal")
        frame.append("-DVELOX_PANEL_REBIND")
    if candidate:
        frame.append("-DVELOX_PANEL_CANDIDATE")
    if stock:
        from target.stock_panel import prepare_iris
        firmware = prepare_iris()
        if board:
            import secrets
            if os.environ.get("PANEL_REPLAY") == "1":
                from target.outcomes import run_suffix
                label = json.loads(Path("/session.json").read_text())["label"]
                require(run_suffix(label), "invalid panel session")
            else:
                label = secrets.token_hex(16)
            frame.extend(["-DVELOX_GENERIC_INIT", '-DVELOX_GENERIC_PANEL_ID="'+label+'"'])
        frame.append("-DCHECK_STOCK_IRIS")
    if os.environ.get("PANEL_RECOVERY_LAB") == "1":
        require(stock and board and candidate and
                (not os.environ.get("PANEL_REPLAY") or os.environ.get("PANEL_ROUTE_CANDIDATE") == "1"),
                "invalid recovery lab")
        if os.environ.get("PANEL_ROUTE_CANDIDATE") == "1":
            from target.route_candidate import generate
            generate(record("receipt")["partitions"])
            source = Path("/project/platform/oneplus12/ram/recovery_route.c")
            if os.environ.get("VELOX_OTA_SLOT_A") == "1":
                frame.append("-DVELOX_OTA_SLOT_A")
            frame.append("-lcrypto")
        else:
            source = Path(__file__).with_name("recovery_init.c")
    subprocess.run(["gcc", "-Wall", "-Wextra", "-Werror", "-static", "-Os", "-s", "-I.",
                    source, *frame, "-o", "velox-init"], check=True)
    subprocess.run(["llvm-strip-19", "--strip-debug", "-o", "panel.ko", panel], check=True)
    require(inspect_module(Path("panel.ko")) == modules["msm_drm"], "changed stripped interfaces")

    if stock:
        require(retain and suppliers and not iris and not embedded, "wrong stock panel profile")
        if board:
            from target.generic_panel import run as exercise
            exercise(vendor, files, options(synthetic_primary(primary), secondary), firmware, label)
            return
        from target.stock_panel import replay
        replay(vendor, files, sequence, options(primary, secondary), firmware)
        return

    if embedded:
        from target.panel_embedded import build
        inputs = options(synthetic_primary(primary), secondary)
        build(files, inputs, vendor, board=board, candidate=candidate)
        return

    def pack(missing=False):
        entries = ["velox-init", "panel.ko"]
        if iris:
            entries.extend(["iris_probe.ko", "lib", "lib/firmware"])
            entries.extend("lib/firmware/"+name for name in FILES if not missing or name != PANEL)
        extra = subprocess.check_output(["bsdtar", "--format", "newc", "-cnf", "-", *entries])
        Path("test.initrd").write_bytes(extra + ram)

    pack()
    cases = {}
    inputs = options(primary, secondary)
    if iris:
        inputs = {key: inputs["selected"] for key in ("selected", "unbound", "no-config")}
    for case, option in inputs.items():
        mode = case
        if case == "no-config":
            pack(missing=True)
            mode = "selected"
        if case == "unbound" and not suppliers:
            continue
        log = Path("/proof") / (case + ".log")
        subprocess.run(COMMAND + ["-kernel", "/strict/Image", "-initrd", "test.initrd",
                       "-serial", "file:" + str(log), "-append", f"console=ttyAMA0 ro panic=1 CASE={mode} {option}"],
                       check=True, timeout=90)
        cases[case] = (iris_result if iris else validate)(log.read_text(errors="replace"), files, case)
    result = dict(cases=cases, synthetic_selectors=[primary, secondary], stripped_bytes=Path("panel.ko").stat().st_size, load_order=sequence,
                  virtual_hardware=True, physical_binding_verified=False, display_verified=False,
                  native_boot_verified=False)
    if retain:
        result.update(module_sha256=report["module_sha256"], memblock_free_imported=False,
                      physical_handoff_verified=False, flashable=False)
    if iris:
        result["probe_before_display"] = True
    Path("/proof/report.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    require(sys.argv[1:] in ([], ["--suppliers"], ["--iris"], ["--retain-splash"], ["--stock-retain"]), "unknown display test")
    run(suppliers=bool(sys.argv[1:]), iris=sys.argv[1:] == ["--iris"], retain=sys.argv[1:] in (["--retain-splash"], ["--stock-retain"]),
        stock=sys.argv[1:] == ["--stock-retain"])
