# SPDX-License-Identifier: AGPL-3.0-only
"""Rehearse the default Velox display entry with the unmodified 12.11 kernel."""
import json
import os
from pathlib import Path

from boot_identity import properties
from builtin.check import digest
from device import require
from ram.start import bootconfig
from target import direct, gpio_lab, panel_smem, poweroff, quiet
from target.fixture import slot_config, merged_board
from target.generic_direct import command, full_config, layout
from target.handoff import word
from target.outcomes import run_suffix
from target.image_v4 import arm64
from target.init_boot import padded_ramdisk
from target.panel_candidate import check_program, key_program, rebind_program
from target.placement_replay import expand_tree
from target.stock_panel import build
from target.usb_entry import record

CASES = {"project-match": "reject panel suppliers", "gpio-stop": "stop volume down",
         "project-other": "reject panel project", "damaged": "reject Iris firmware",
         "bad-sn": "reject panel selection", "override": "reject panel request",
         "wrong-slot": "reject slot", "storage": "reject storage", "silent": "reject panel suppliers"}


def verify(text, mode, files, label=None):
    expected = CASES[mode]
    marker = "VELOX07 waffle pid1 "+expected+run_suffix(label)
    require(text.count("VELOX07 waffle pid1 ") == text.count(marker+"\n") == 1 and
            text.count("reboot: Power down") == 1 and text.index(marker) < text.index("reboot: Power down")
            and not any(x in text for x in ("Kernel panic", "Oops:", "BUG:", "WARNING:", "Decoding failed",
                        "Unknown symbol", "module verification failed", "disagrees about version", "rdinit=",
                        "panel committed", "VXPANEL exact mode rebind", "VXBOARD loaded /panel.ko")),
            "wrong panel outcome")
    if mode == "silent":
        return None
    require(text.count(" as init process") == text.count("Run /init as init process") == 1 and
            text.count("VELOX07 "+expected+"\n") == 1, "wrong default entry")
    loaded = [line.partition("VXBOARD loaded ")[2] for line in text.splitlines() if "VXBOARD loaded " in line]
    active = mode in ("project-match", "project-other", "gpio-stop")
    require(loaded == (files[:-1] if active else []) and
            text.count("VXIRIS checked 6") == int(active), "unexpected driver sequence")
    if active:
        project = 22824 if mode == "project-other" else 22825
        events = ["Run /init as init process", "VXIRIS checked 6", "VXBOARD loaded "+files[0]+"\n",
                  "VXPANEL key early", "VXBOARD loaded "+files[-2]+"\n", f"get_project:{project},"]
        if project == 22825:
            events.append("VXPANEL key ready")
        events.append(marker)
        require(all(text.count(e) == 1 for e in events) and
                [text.index(e) for e in events] == sorted(text.index(e) for e in events),
                "missing project or key evidence")
    return len(loaded)


def wrapped_payload(image, label):
    from init_envelope import validate
    session = json.loads(Path("/session.json").read_text())
    require(session == dict(label=label, image_sha256=digest(image)), "different rebuilt image")
    wrapped = Path("/wrapped.img").read_bytes()
    validate(wrapped, image)
    image = wrapped
    ram = image[4096:4096+word(image, 12)]
    return image, ram


def run(vendor, files, options, firmware, label):
    boot = Path("/boot.img").read_bytes()
    receipt = record("receipt")["partitions"]
    program = Path("velox-init").read_bytes()
    panel = Path("panel.ko").read_bytes()
    recovery = os.environ.get("PANEL_RECOVERY_LAB") == "1"
    routed = os.environ.get("PANEL_ROUTE_CANDIDATE") == "1"
    ota = os.environ.get("VELOX_OTA_SLOT_A") == "1"
    require(not ota or routed, "missing OTA router")
    if routed:
        require(recovery and b"VXRECOVERY rejected" in program and b"/orig\0" in program,
                "missing B recovery route")
    if recovery and not routed:
        require(b"linux,dummy-virt" in program and b"VXRECOVERY" in program, "not a virt router")
    else:
        check_program(program)
    key_program(program, True)
    rebind_program(program, True)
    require(len(files) == 68 and files[-1] == "/panel.ko" and
            digest(panel) == record("panel-retained-candidate")["embedded"]["module_sha256"] and
            digest(boot) == receipt["boot"]["sha256"] and digest(vendor) == receipt["vendor_boot"]["sha256"]
            and label.encode() in program, "unexpected display inputs")
    kernel = boot[4096:4096+word(boot, 8)]
    Path("Image").write_bytes(kernel)
    board = record("boot-path")
    merged = merged_board(board)
    panel_smem.check_route(merged)
    poweroff.prepare(merged)
    Path("smc.dtb").rename("virt.dtb")
    gpio_lab.tree(114)
    Path("keys.dtb").rename("smc.dtb")
    placement = record("boot-placement")
    fragment = vendor[4096:4096+word(vendor, 24)]
    if recovery:
        from target.recovery_order import panel_route
        image, ram, sizes = panel_route(program, panel, firmware, label=label)
    else:
        image, ram, sizes = build(program, panel, word(boot, 16), firmware)
    replay = os.environ.get("PANEL_REPLAY") == "1"
    if replay and not recovery:
        image, ram = wrapped_payload(image, label)
    results = {}
    for mode in (("project-match", "silent") if recovery else CASES):
        current, payload = image, ram
        if mode == "damaged":
            damaged = dict(firmware)
            data = damaged["iris7.fw"]
            damaged["iris7.fw"] = data[:-1]+bytes([data[-1]^1])
            current, payload, _ = build(program, panel, word(boot, 16), damaged)
        setup = "wrong-slot" if mode == "wrong-slot" else "board"
        cfg = full_config(slot_config(setup, bootconfig(vendor), board, "a" if ota else "b"), record("boot-identity"))
        combined, _ = padded_ramdisk(boot, current, fragment+payload, cfg)
        pos = layout(record("window"), placement["chosen"], record("modified-init"),
                     arm64(kernel), len(combined), len(cfg))
        require(pos["zero_fill"] == 0, "different config span")
        Path("test.initrd").write_bytes(combined+cfg)
        args = command(vendor, record("early-args"))+" "+options["bad-sn" if mode == "bad-sn" else "selected"]
        if mode == "override":
            args += " VELOX_PANEL="+label
        if mode != "silent":
            args = args.replace("loglevel=6", "loglevel=7 console=ttyAMA0")
        raw = direct.boot_tree(args, pos["ram"], pos["end"], properties())
        if mode == "silent":
            raw = quiet.reserve(raw)
        raw = panel_smem.attach(raw, pos["kernel"])
        Path("smem.bin").write_bytes(panel_smem.heap(22824 if mode == "project-other" else 22825))
        Path("direct.dtb").write_bytes(expand_tree(raw, placement["fdt_bytes"]))
        Path("entry.bin").write_bytes(direct.trampoline(pos["kernel"], pos["dtb"]))
        load = ["-device", f"loader,file=smem.bin,addr={panel_smem.BASE:#x},force-raw=on"]
        load += direct.loaders(pos["kernel"], pos["dtb"], pos["ram"], storage=mode == "storage")
        if mode == "silent":
            console, status = quiet.capture_console(load, smc=True)
        else:
            log = Path("/proof", mode+".log")
            cmd = poweroff.command()+["-serial", "file:"+str(log)]+load
            status = gpio_lab.cancel(cmd, log) if mode == "gpio-stop" else poweroff.observe(cmd)
            console = log.read_bytes()
        text = console.decode(errors="replace").replace("\r", "")
        count = verify(text, mode, files, label)
        from target.panel_trace import exercise
        exercise(text, mode, label, CASES[mode])
        results[mode] = dict(status, outcome=CASES[mode], observed_loads=count)
    report = dict(sizes, build_bound_checkpoints=True, entry="/init", kernel_source="12.11 boot", cases=results, virtual_hardware=True,
                  physical_binding_verified=False, display_verified=False, device_boot_verified=False,
                  signed=False, phone_contacted=False)
    if routed:
        report.update(recovery_pins=12 if Path("/velox-recovery.img").exists() else 10, ota_first_stage=True, virtual_model_required=False)
    if ota:
        report.update(ota_target_slot="a", ota_overlay=11)
    if routed and not replay:
        for name, content in (("init_boot.route.lab.img", image),
                              ("session.json", (json.dumps(dict(label=label, image_sha256=digest(image)))+"\n").encode())):
            with os.fdopen(os.open("/proof/"+name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
                f.write(content)
    if recovery and not replay:
        Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")
        return
    if replay:
        report.update(rebuilt_payload_matches=True, envelope_verified=True)
        Path("/proof/replay.json").write_text(json.dumps(dict(image_sha256=digest(image)))+"\n")
        Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")
        return
    Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")
    Path("/proof/init_boot.panel.lab.img").write_bytes(image)
    Path("/proof/session.json").write_text(json.dumps(dict(label=label, image_sha256=digest(image)))+"\n")
