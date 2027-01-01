# SPDX-License-Identifier: AGPL-3.0-only
"""Test complete Recovery overlay order and an isolated stock handoff on diskless virt."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

from device import require
from modified_init import decode, entries
from ram.package import archive
from ram.start import bootconfig
from target.fixture import COMMAND, config_for, identity_tree, verify_board
from target.generic_entry import PAGE, inputs, pack, pack_archive
from target.handoff import word
from target.init_boot import padded_ramdisk


def rename(raw, old, new):
    before = entries(raw)
    require(len(old) == len(new) and old in before and new not in before, "unexpected archive layout")
    pos = 0
    while raw[pos:pos+6] == b"070701":
        length = int(raw[pos+94:pos+102], 16)
        size = int(raw[pos+54:pos+62], 16)
        pos += 110
        if raw[pos:pos+length] == old+b"\0":
            result = raw[:pos]+new+raw[pos+len(old):]
            before[new] = before.pop(old)
            require(entries(result) == before, "changed file during rename")
            return result
        pos = (((pos+length+3) & ~3)+size+3) & ~3
    raise ValueError("missing archive member")


def combine(stock, program, *, panel=None, firmware=None):
    renamed = rename(stock, b"init", b"orig")
    overlay = gzip.decompress(archive(program, generic=True, lab_panel=panel, iris=firmware))
    tail = renamed.rindex(b"TRAILER!!!\0")-110
    start = overlay.index(b"panel.ko\0" if panel else b"init\0")-110
    require(not (tail % 4 or start % 4) and renamed[tail:tail+6] == overlay[start:start+6] == b"070701",
            "invalid splice boundary")
    merged = renamed[:tail]+overlay[start:]
    merged += bytes(-len(merged) % 512)
    expected = entries(renamed)
    if panel:
        extra = entries(overlay)
        for name in (b"proc", b"dev", b"sys", b"dev/console", b"dev/kmsg"):
            del extra[name]
        require(not expected.keys() & extra.keys(), "overlapping panel paths")
        expected.update(extra)
    expected[b"init"] = (stat.S_IFREG | 0o500, len(program), hashlib.sha256(program).digest())
    require(entries(merged) == expected, "changed stock archive")
    return merged


def verify(log, mode):
    require(log.count("Run /init as init process") == log.count(" as init process") == 1 and
            not any(s in log for s in ("Kernel panic", "Oops:", "BUG:", "Decoding failed",
                                        "Initramfs unpacking failed", "rdinit=")), "unexpected kernel result")
    request = "VXRECOVERY stock first stage requested"
    first = "init: init first stage started!"
    if mode in ("stock", "routed"):
        require(log.count(first) == 1 and log.count(request) == int(mode == "routed") and
                "VELOX07" not in log and "VXRECOVERY rejected" not in log and
                log.index(first) < log.index("init: Loading module ") <
                log.index("reboot: Restarting system with command 'recovery'"), "wrong first stage")
        if mode == "routed":
            require(log.index(request) < log.index(first), "late dispatch")
        return "stock first stage, requested recovery restart"
    require(first not in log and request not in log, "unexpected stock handoff")
    if mode == "incomplete":
        require("VELOX07" not in log and log.count("VXRECOVERY rejected") == 1
                and log.count("reboot: Power down") == 1, "incomplete Recovery accepted")
        return "incomplete Recovery rejected"
    require(mode in ("normal", "shadowed"), "unexpected case")
    verify_board("board", log, entry="/init")
    return "Velox worker ready"


def panel_route(program, panel, firmware, *, label=None):
    # Run both branches with the exact same multiblock stream.
    from ram.start import compress
    from layout import aligned
    from target.generic_entry import SIZE
    import struct
    record, boot, vendor, _, fragment, version = inputs()
    board = record("boot-path")
    identity_tree(board)
    stock = Path("/init_boot.img").read_bytes()
    require(hashlib.sha256(stock).hexdigest() == record("receipt")["partitions"]["init_boot"]["sha256"]
            and word(stock, 16) == version, "different generic source")
    raw = decode(stock[PAGE:PAGE+word(stock, 12)])[1]
    merged = combine(raw, program, panel=panel, firmware=firmware)
    boundary = 8 << 20
    ram = compress(merged[:boundary])+compress(merged[boundary:])[4:]
    require(decode(ram)[1] == merged and len(merged) > boundary, "bad multi-block archive")
    free = SIZE-PAGE-aligned(len(ram))
    require(free >= 2*PAGE, "insufficient room for metadata")
    header = struct.pack("<8s9I", b"ANDROID!", 0, len(ram), version, 1584, 0, 0, 0, 0, 4)
    image = (header.ljust(PAGE, b"\0")+ram).ljust(SIZE, b"\0")
    if os.environ.get("PANEL_REPLAY") == "1":
        from target.generic_panel import wrapped_payload
        require(os.environ.get("PANEL_ROUTE_CANDIDATE") == "1" and label, "invalid route replay")
        image, ram = wrapped_payload(image, label)
    dedicated = Path("/velox-recovery.img")
    recovery = (dedicated if dedicated.exists() else Path("/recovery.img")).read_bytes()
    prefix = recovery[PAGE:PAGE+word(recovery, 12)]
    from target.fixture import slot_config
    slot = "a" if os.environ.get("VELOX_OTA_SLOT_A") == "1" else "b"
    config = slot_config("board", bootconfig(vendor), board, slot)
    args = vendor[28:2076].split(b"\0", 1)[0].decode("ascii")+" console=ttyAMA0 ro panic=1"

    def run_case(name, middle=prefix, cfg=config, extra=""):
        data, _ = padded_ramdisk(boot, image, fragment+middle+ram, cfg)
        Path("ram").write_bytes(data+cfg)
        log = Path("/proof", name+".log")
        subprocess.run(COMMAND+["-kernel", "kernel", "-initrd", "ram", "-append", args+extra,
                                "-dtb", "board.dtb", "-serial", "file:"+str(log)], check=True, timeout=90)
        return verify(log.read_text(errors="replace"), "routed" if name == "routed" else "incomplete")

    outcome = run_case("routed")
    checks = {}
    if os.environ.get("PANEL_ROUTE_CANDIDATE") == "1":
        from target.route_candidate import corrupt
        full = decode(prefix, limit=64 << 20)[1]
        for name, changed in (("missing", rename(full, b"system/bin/recovery", b"system/bin/disabled")),
                              ("changed", corrupt(full, b"system/bin/recovery"))):
            run_case(name, subprocess.check_output(["lz4", "-l", "-c"], input=changed))
            checks[name] = "rejected"
        if dedicated.exists():
            from target.route_candidate import EXTRA
            for name, key in zip(("certificates", "updater"), EXTRA):
                run_case(name, subprocess.check_output(["lz4", "-l", "-c"], input=corrupt(full, key)))
                checks[name] = "rejected"
        run_case("other-slot", cfg=slot_config("wrong-slot", bootconfig(vendor), board, slot))
        checks["other-slot"] = "rejected"
        run_case("selector", extra=" VELOX_RUN="+"1"*32)
        checks["selector"] = "rejected"
    if os.environ.get("RECOVERY_PLACEMENT_LAB") == "1":
        from target.recovery_placement import replay
        report = replay(boot, vendor, recovery, image, merged)
        Path("/proof/placement.json").write_text(json.dumps(report, indent=2)+"\n")
    if os.environ.get("RECOVERY_SERVICE_LAB") == "1":
        from target.recovery_service import diagnose
        report = diagnose(boot, fragment, prefix, config, args, stock, image)
        Path("/proof/service.json").write_text(json.dumps(report, indent=2)+"\n")
    return image, ram, dict(archive_bytes=len(merged), compressed_bytes=len(ram), free_bytes=free,
                            recovery_outcome=outcome, recovery_checks=checks, recovery_ui_verified=False, lz4_blocks=2)


def run():
    record, boot, vendor, _, fragment, version = inputs()
    board = record("boot-path")
    identity_tree(board)
    stock = Path("/init_boot.img").read_bytes()
    require(hashlib.sha256(stock).hexdigest() == record("receipt")["partitions"]["init_boot"]["sha256"]
            and word(stock, 16) == version, "wrong stock image")
    recovery = Path("/recovery.img").read_bytes()
    prefix = recovery[PAGE:PAGE+word(recovery, 12)]
    raw = decode(stock[PAGE:PAGE+word(stock, 12)])[1]
    subprocess.run(["gcc", "-DVELOX_WAFFLE_PROBE", "-DVELOX_GENERIC_INIT", "-Os", "-static", "-s",
                    "-Wall", "-Wextra", "-Werror", Path(__file__).with_name("recovery_init.c"),
                    "-o", "router"], check=True, timeout=60)
    merged = combine(raw, Path("router").read_bytes())
    routed = pack_archive(merged, version)
    require(decode(routed[PAGE:PAGE+word(routed, 12)])[1] == merged, "bad compression")
    from target.generic_entry import compile_init
    plain = pack(compile_init(), version)
    incomplete = rename(decode(prefix, limit=64 << 20)[1], b"system/bin/recovery", b"system/bin/disabled")
    broken = subprocess.check_output(["lz4", "-l", "-c"], input=incomplete)
    config = config_for("board", bootconfig(vendor), board)
    args = vendor[28:2076].split(b"\0", 1)[0].decode("ascii")+" console=ttyAMA0 ro panic=1"
    cases = {}
    for mode, middle, image in (("stock", prefix, stock), ("routed", prefix, routed),
                                ("normal", b"", routed), ("shadowed", prefix, plain),
                                ("incomplete", broken, routed)):
        ram = image[PAGE:PAGE+word(image, 12)]
        data, _ = padded_ramdisk(boot, image, fragment+middle+ram, config)
        Path("ram").write_bytes(data+config)
        log = Path("/proof", mode+".log")
        subprocess.run(COMMAND+["-kernel", "kernel", "-initrd", "ram", "-append", args,
                               "-dtb", "board.dtb", "-serial", "file:"+str(log)], check=True, timeout=90)
        cases[mode] = verify(log.read_text(errors="replace"), mode)
    report = dict(cases=cases, stock_generic_files=len(entries(raw)), routed_ramdisk_bytes=word(routed, 12),
                  recovery_bytes=len(prefix), recovery_ui_verified=False, physical_restore_verified=False,
                  device_boot_verified=False, phone_contacted=False)
    Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    run()
