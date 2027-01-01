# SPDX-License-Identifier: AGPL-3.0-only
"""QEMU-only integration of the default /init with the measured USB driver sequence."""
import hashlib
import json
from pathlib import Path
import secrets

from acm.generic import bind
from boot_identity import properties
from ram.start import bootconfig
from ram.verify import require
from target import direct, poweroff, quiet, usb_entry
from target.fixture import config_for, merged_board
from target.generic_direct import command, full_config, layout
from target.generic_entry import inputs, compile_init, pack, unpack
from target.image_v4 import arm64
from target.init_boot import padded_ramdisk
from target.outcomes import PREFIX
from target.placement_replay import expand_tree

CASES = dict(board="reject USB suppliers", storage="reject storage", override="reject USB request",
             **{"wrong-slot":"reject slot", "silent":"reject USB suppliers"})


def check(log, mode, modules):
    expected = CASES[mode]
    marker = PREFIX + expected
    require(log.count(PREFIX) == log.count(marker+"\n") == log.count("reboot: Power down") == 1
            and log.index(marker) < log.index("reboot: Power down"), "wrong USB outcome")
    require(not any(x in log for x in ("Kernel panic", "BUG:", "Oops:", "WARNING:", "Decoding failed",
                                       "USB session released", "dummy_hcd", "worker-ready",
                                       "module verification failed", "disagrees about version")),
            "fault or unexpected USB success")
    if mode == "silent":
        return
    loads = [f"PHY /lib/modules/{name}.ko errno=0" for name in modules] if mode == "board" else []
    lines = [s[s.index("VELOX07 "):] if "VELOX07 " in s else s for s in log.splitlines()
             if "VELOX07 " in s or "PHY " in s]
    require(log.count(" as init process") == log.count("Run /init as init process") == 1 and
            "rdinit=" not in log and lines == loads+[marker, "VELOX07 "+expected], "wrong USB stages")


def run():
    record, boot, vendor, kernel, fragment, version = inputs()
    usb_entry.generate(Path("/tmp"))
    label = secrets.token_hex(16)
    program = compile_init("-I/tmp", "-DVELOX_BOARD_USB_ENTRY", '-DVELOX_GENERIC_USB_ID="'+label+'"')
    require(label.encode() in program and b"/dev/block/" not in program, "wrong USB profile")
    image = pack(program, version)
    ram = unpack(image, program, version)
    board = record("boot-path")
    poweroff.prepare(merged_board(board))
    Path("Image").write_bytes(kernel)
    placement = record("boot-placement")
    modules = record("phy")["early_order"] + ["nvmem_qcom-spmi-sdam", "eud"]
    results = {}
    for mode, expected in CASES.items():
        cfg = config_for("wrong-slot" if mode == "wrong-slot" else "board", bootconfig(vendor), board)
        cfg = full_config(cfg, record("boot-identity"))
        combined, _ = padded_ramdisk(boot, image, fragment+ram, cfg)
        pos = layout(record("window"), placement["chosen"], record("modified-init"),
                     arm64(kernel), len(combined), len(cfg))
        require(pos["zero_fill"] == 0, "unexpected configuration length")
        Path("test.initrd").write_bytes(combined+cfg)
        silent = mode == "silent"
        args = command(vendor, record("early-args"))
        if not silent:
            args = args.replace("loglevel=6", "loglevel=7 console=ttyAMA0")
        if mode == "override":
            args += " VELOX_USB="+label
        tree = direct.boot_tree(args, pos["ram"], pos["end"], properties())
        raw = expand_tree(quiet.reserve(tree) if silent else tree, placement["fdt_bytes"])
        Path("direct.dtb").write_bytes(raw)
        Path("entry.bin").write_bytes(direct.trampoline(pos["kernel"], pos["dtb"]))
        load = direct.loaders(pos["kernel"], pos["dtb"], pos["ram"], storage=mode == "storage")
        if silent:
            console, shutdown = quiet.capture_console(load, smc=True)
        else:
            log = Path(mode+".log")
            shutdown = poweroff.observe(poweroff.command()+["-serial", "file:"+str(log)]+load)
            console = log.read_bytes()
        check(console.decode(errors="replace").replace("\r", ""), mode, modules)
        results[mode] = dict(shutdown, outcome=expected, serial=not silent,
                             observed_loads=None if silent else len(modules) if mode == "board" else 0)
    Path("init_boot.usb.lab.img").write_bytes(image)
    session = dict(label=label, image_sha256=hashlib.sha256(image).hexdigest())
    require(bind(image, program, session) == label, "session mismatch")
    Path("session.json").write_text(json.dumps(session)+"\n")
    result = dict(entry="/init", kernel_source="12.11 boot", cases=results,
                  embedded_session=True, image_bytes=len(image), signed=False,
                  usb_exchange_verified=False, device_boot_verified=False, phone_contacted=False)
    Path("generic-usb.json").write_text(json.dumps(result, indent=2)+"\n")


if __name__ == "__main__":
    run()
