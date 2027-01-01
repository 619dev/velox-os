# SPDX-License-Identifier: AGPL-3.0-only
"""Replay the embedded display entry with measured external archive geometry on virt."""
import json
import os
from pathlib import Path
import secrets
import subprocess

from builtin.check import digest
from device import require
from ram.start import bootconfig
from target import dispatch, gpio_lab, entry_payload, panel_smem, poweroff, vkms
from target.cmdline import vendor_args
from target.direct import STUB, addresses, boot_tree, trampoline
from target.entry_check import ramdisk
from target.fixture import config_for
from target.measured_initrd import fixture
from target.panel_lab import iris_result
from target.placement_replay import expand_tree
from target.usb_entry import record


def place_initrd(window, data):
    # addresses() measures the file passed to the QEMU loader.
    Path("test.initrd").write_bytes(data)
    layout = addresses(window)
    require(layout[3] - layout[2] == len(data), "changed initrd extent")
    return layout


def receipt(text, case, label, config_bytes):
    if case != "selected":
        require("VXFRAME" not in text and "[drm] Initialized vkms" not in text,
                "unexpected display after rejection")
        return None
    result = vkms.validate(text, label, config_bytes=config_bytes)
    require(text.index("VXPANEL matched port 1") < text.index("[drm] Initialized vkms ")
            and text.index("VXFRAME done") < text.index("VXPANEL no device"),
            "receipt outside display checks")
    return result


BOARD_CASES = {"project-match": ("reject panel suppliers", 64), "project-other": ("reject panel project", 64),
               "selected": ("reject panel project", 64), "bad-id": ("reject panel selection", 0),
               "bad-sn": ("reject panel selection", 0),
               "unexpected-secondary": ("reject panel selection", 0),
               "wrong-init": ("reject split inputs", 0), "no-request": ("reject panel request", 0),
               "driver-stall": ("reject driver timeout", 10)}


def project_evidence(text):
    failure = "unable to acquire smem SMEM_PROJECT entry"
    last = text.rfind("VXBOARD loaded ")
    stop = text.find("VELOX07 waffle pid1 reject panel project")
    require(0 <= last < text.find(failure, last) < stop, "missing project lookup evidence")
    return text.count(failure, last, stop)


def project_result(text, case):
    project = panel_smem.PROJECTS[case]
    markers = ["get smem size=136, size of ocdt=136", f"KE Project:{project},",
               f"get_project:{project},", "oplus project info loading finished"]
    if case == "project-match":
        markers.extend(["VXPANEL rails 0", "VXPANEL missing suppliers 7f"])
    markers.append("VELOX07 waffle pid1 " + BOARD_CASES[case][0])
    require(all(text.count(marker) == 1 for marker in markers) and
            text.count("get smem size=") == text.count("KE Project:") == text.count("get_project:") == 1 and
            "unable to acquire smem SMEM_PROJECT entry" not in text and
            text.count("VXPANEL rails ") == text.count("VXPANEL missing suppliers") == int(case == "project-match"),
            "unexpected SMEM project probe")
    positions = [text.index(marker) for marker in markers]
    require(0 <= text.rfind("VXBOARD loaded ") < positions[0] and positions == sorted(positions),
            "unordered SMEM project evidence")
    return dict(synthetic_project=project, project_bytes=136, supplier_check=case == "project-match")


def board_result(text, files, case, label):
    from target.entry_check import evidence, timeout_evidence
    if case in ("gpio-stall", "clock-stall"):
        expected = "stop volume down" if case == "gpio-stall" else "reject driver timeout"
        count = 56
        require(files[55:57] == ["/lib/modules/pinctrl-spmi-gpio.ko", "/lib/modules/clk-qcom.ko"] and
                text.count("VXPANEL key early") == 1 and "VXPANEL key ready" not in text and
                0 <= text.rfind("VXBOARD loaded ") < text.find("VXPANEL key early") <
                text.find("VELOX07 waffle pid1 " + expected), "missing early GPIO observer")
    elif case == "gpio-wrong":
        expected, count = "reject panel suppliers", 67
        require("VXPANEL key " not in text and
                0 <= text.rfind("VXBOARD loaded ") < text.find("get_project:22825,") <
                text.find("VELOX07 waffle pid1 reject panel suppliers"), "wrong key accepted")
    elif case == "gpio-stop":
        expected, count = "stop volume down", 67
        require(text.count("VXPANEL key ready") == text.count("VXPANEL key early") == 1 and
                text.index("VXBOARD loaded "+files[55]) < text.index("VXPANEL key early") <
                text.index("VXBOARD loaded "+files[56]) and
                0 <= text.rfind("VXBOARD loaded ") < text.find("get_project:22825,") <
                text.find("VXPANEL key ready") < text.find("VELOX07 waffle pid1 stop volume down"),
                "missing or unordered GPIO monitor")
    else:
        expected, count = ("stop volume down", 10) if case == "key-stop" else BOARD_CASES[case]
        if count == 64 and len(files) == 68:
            count = 67
    evidence(text, label, expected, [])
    loads = [line for line in text.splitlines() if "VXBOARD" in line]
    require(len(files) in (65, 68) and files[-1] == "/panel.ko" and
            loads == ["VXBOARD loaded "+name for name in files[:count]] and
            not any(k in text for k in ("VXFRAME", "VXIRIS", "Initialized vkms", "panel committed")),
            "unexpected board display sequence")
    if case in ("key-stop", "gpio-stop", "gpio-stall"):
        timeout_evidence(text, "VELOX07 waffle pid1 stop volume down", 2)
    if case in ("driver-stall", "clock-stall"):
        timeout_evidence(text)
    result = dict(outcome=expected, loaded=count, display_committed=False)
    if case in panel_smem.PROJECTS:
        result.update(project_result(text, case))
    else:
        require("VXPANEL rails " not in text and "VXPANEL missing suppliers" not in text, "unexpected supplier check")
    if case == "selected":
        result["project_lookup_failures"] = project_evidence(text)
    return result


QUIET = {"full-command": ("selected", "reject panel suppliers"),
         "full-unexpected-secondary": ("unexpected-secondary", "reject panel selection")}


def replay(files, options, vendor, *, board=False, capture=None, position=None, memory=False, generic=None):
    require(generic is None or memory, "unexpected external input")
    from target import memory_lab
    require(not memory or capture is not None, "memory lab needs capture")
    from boot_identity import properties
    if board:
        from target.fixture import merged_board
        from target import panel_command
        from target.quiet import capture_console
        from ram.warm import reserve
        merged = merged_board(record("boot-path"))
        panel_smem.check_route(merged)
        board_args, = merged.strings(merged.node("/chosen"), "bootargs")
    if capture is not None:
        require(board and files is None and os.environ.get("PANEL_KEY_CANDIDATE") != "1",
                "capture replay cannot export")
        label, image, command = capture
    else:
        image = Path("/work/target/arch/arm64/boot/Image").read_bytes()
    info = dict(kernel_sha256=digest(image), kernel_bytes=len(image))
    stock = record("receipt")["partitions"]
    require(digest(vendor) == stock["vendor_boot"]["sha256"], "wrong vendor")
    payload, transport = entry_payload.pack(Path("/boot.img").read_bytes(), image, info,
                                            record("fastboot"), stock["boot"])
    config = config_for("board", bootconfig(vendor), record("boot-path"))
    if generic is None:
        ram = ramdisk(vendor, "board")
    else:
        size = record("layout")["vendor_boot"]["ramdisk_bytes"]
        ram = vendor[4096:4096+size] + generic
    window, external, geometry = fixture(record("window"), record("initrd-range"), ram, config)
    kernel, dtb, start, end = place_initrd(window, external)
    if capture is not None:
        dispatch.entry(image, kernel, dtb)
        code = dispatch.stub(kernel, dtb)
        require(STUB + len(code) <= kernel, "dispatch overlaps kernel")
    else:
        code = trampoline(kernel, dtb)
    Path("entry.bin").write_bytes(code)
    subprocess.run((memory_lab.command() if memory else poweroff.command()) + ["-machine", "dumpdtb=smc.dtb"], check=True, timeout=30)
    builtin, = [json.loads(s.split("=", 1)[1]) for s in Path("/strict/derived.config").read_text().splitlines()
                if s.startswith("CONFIG_CMDLINE=")]
    results = {}
    cases = (*QUIET, *BOARD_CASES) if board else ("selected", "unbound", "missing-secondary", "wrong-init", "driver-stall")
    if board and os.environ.get("PANEL_KEY_LAB") == "1":
        cases = ("key-stop", "project-match", "full-command", "driver-stall")
    key = os.environ.get("PANEL_KEY_CANDIDATE") == "1"
    if key or capture is not None:
        require(board and os.environ.get("PANEL_KEY_LAB") != "1", "unexpected key profile")
        Path("smc.dtb").rename("virt.dtb")
        gpio_lab.tree(114)
        Path("keys.dtb").rename("smc.dtb")
        cases = ("gpio-stall", "gpio-stop", "clock-stall", *cases, "gpio-wrong")
    if capture is not None:
        cases = ("full-command", "full-bad-sn")
    if memory:
        cases = (*cases, "no-log-control")
    if generic is not None:
        cases = (*cases, "expanded-config")
    for variant in cases:
        case = "full-command" if variant in ("no-log-control", "expanded-config") else variant
        if case == "gpio-wrong":
            gpio_lab.tree(115)
            Path("keys.dtb").replace("smc.dtb")
        quiet = case in QUIET or case == "full-bad-sn"
        if quiet:
            mode, expected = ("bad-sn", "reject panel selection") if case == "full-bad-sn" else QUIET[case]
        matched = quiet or case in ("gpio-stop", "gpio-wrong")
        smem = matched or case in panel_smem.PROJECTS
        data = external
        if variant == "expanded-config":
            from target.generic_lab import expanded_config
            data = ram + expanded_config(config, record("boot-identity"), len(external)-len(ram))
        if not quiet:
            mode = case
        fault = {"key-stop": "driver-stall", "gpio-stall": "clock-stall"}.get(case, case)
        if fault in ("wrong-init", "driver-stall", "clock-stall"):
            _, wrong, _ = fixture(record("window"), record("initrd-range"),
                                  ramdisk(vendor, fault), config)
            require(wrong != external and len(wrong) == len(external), "invalid negative fixture")
            data, mode = wrong, "selected"
        if case != "selected":
            require(place_initrd(window, data) == (kernel, dtb, start, end), "changed replay layout")
        if case in ("no-request", "gpio-stop", "gpio-wrong") or case in panel_smem.PROJECTS:
            mode = "selected"
        suffix = "loglevel=7 init=/init ro panic=1 console=ttyAMA0 CASE=" + mode + " " + options[mode]
        if case == "key-stop":
            suffix = suffix.replace("CASE=selected", "CASE=key-stop")
        if capture is not None:
            extracted, args = image, command
        else:
            label = secrets.token_hex(16)
            while label[-8:-4] == label[-4:]:
                label = secrets.token_hex(16)
            panel = label if board and case != "no-request" else None
            extracted, args = entry_payload.extract(payload, label, vendor_args(vendor),
                                                    "" if quiet else suffix, None, None, panel=panel)
        if quiet:
            args, budget = panel_command.layout(board_args, vendor_args(vendor), args, options[mode],
                                                record("bootarg-layout"), Path("/strict/derived.config").read_text(),
                                                position=position)
        require(extracted == image, "changed embedded image")
        Path("entry.Image").write_bytes(extracted)
        if memory:
            args += " loglevel=7 console=ttyAMA0"
        raw = boot_tree(args, start, end, properties() if board else None)
        if quiet and not memory:
            raw = reserve(raw)
        if smem:
            raw = panel_smem.attach(raw, kernel)
            Path("smem.bin").write_bytes(panel_smem.heap(22825 if matched else panel_smem.PROJECTS[case]))
        if memory:
            raw, reservations = memory_lab.attach(raw, merged, omit_log=variant == "no-log-control")
        tree = expand_tree(raw, record("boot-placement")["fdt_bytes"])
        gaps = entry_payload.headroom(kernel, transport["runtime_bytes"], dtb, len(tree), start)
        require(transport.setdefault("gaps", gaps) == gaps, "inconsistent placement")
        Path("board.dtb").write_bytes(tree)
        log = Path("/proof", case+".log")
        cmd = [] if quiet else poweroff.command() + ["-serial", "file:"+str(log)]
        if smem:
            cmd += ["-device", f"loader,file=smem.bin,addr={panel_smem.BASE:#x},force-raw=on"]
        for name, addr in (("entry.Image", kernel), ("board.dtb", dtb), ("test.initrd", start), ("entry.bin", STUB)):
            cpu = ",cpu-num=0" if addr == STUB else ""
            cmd += ["-device", f"loader,file={name},addr={addr:#x},force-raw=on{cpu}"]
        if memory:
            text, shutdown = memory_lab.observe(cmd, reservations, expected)
            outcome = panel_command.verify(text, builtin+" "+args, label, expected)
            budget["modeled_bytes"] = len(builtin)+1+len(args)
            budget["spare_bytes"] = 2047-budget["modeled_bytes"]
            results[variant] = dict(outcome, **budget, **shutdown)
            results[variant]["serial"] = True
            if generic is not None:
                length = 1326 if variant == "expanded-config" else 331
                nodes = 82 if variant == "expanded-config" else 26
                require(text.count(f"Load bootconfig: {length} bytes {nodes} nodes") == 1,
                        "unexpected parsed bootconfig")
                results[variant].update(bootconfig_bytes=length, bootconfig_nodes=nodes,
                                        external_padding_bytes=len(data)-len(ram)-length-20,
                                        initramfs_unpacked=True, sole_init="/velox-init")
            continue
        if quiet:
            console, shutdown = capture_console(cmd, smc=True)
            if capture is None:
                log.write_bytes(console)
            outcome = panel_command.verify(console.decode(errors="replace"), builtin+" "+args, label, expected)
            results[case] = dict(outcome, **budget, **shutdown)
            continue
        if case in ("gpio-stop", "gpio-stall"):
            shutdown = gpio_lab.cancel(cmd, log, early=case == "gpio-stall")
        else:
            shutdown = poweroff.observe(cmd)
        text = log.read_text(errors="replace")
        poweroff.check_start(text)
        entry_payload.check_command(text, builtin, args)
        if board:
            results[case] = dict(board_result(text, files, case, label), **shutdown)
            continue
        config_bytes = len(config)-20
        results[case] = dict(iris_result(text, files, case, config_bytes=config_bytes), **shutdown)
        results[case]["virtual_receipt"] = receipt(text, case, label, config_bytes)
    report = dict(info, transport=transport, cases=results, external_bytes=len(external),
                  synthetic_generic=generic is None, synthetic_zero_bytes=geometry["synthetic_zero_bytes"],
                  virtual_hardware=True, external_test_overlay=False, native_boot_verified=False,
                  display_verified=False)
    if key:
        for case in ("gpio-stop", "gpio-stall", "clock-stall", "gpio-wrong"):
            report[case.replace("-", "_")] = results.pop(case)
    if capture is not None:
        return report, None
    Path("/proof/report.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
    return report, payload
