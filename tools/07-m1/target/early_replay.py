# SPDX-License-Identifier: AGPL-3.0-only
"""Diskless ARM64 early PSCI controls. No firmware execution or USB access."""
import json
from pathlib import Path
import secrets
import subprocess

from boot_identity import properties
from builtin.check import digest
from device import require
from ram.start import bootconfig
from target import cmdline, dispatch, entry_payload, poweroff, reset_probe
from target.direct import STUB, addresses, boot_tree
from target.entry_check import ramdisk
from target.fixture import config_for, merged_board
from target.generic_lab import unpacked
from target.measured_initrd import fixture
from target.outcomes import run_suffix
from target.placement_replay import expand_tree
from target.strict_capture import board_line, command_budget
from target.usb_entry import record

OFF = 0x84000008
CPU_ON = 0xc4000003


def tagged(plain, token):
    require(run_suffix(token) and len(plain) >= 4096 and plain[:8] == b"ANDROID!" and
            int.from_bytes(plain[40:44], "little") == 4 and not any(plain[44:1580]), "unexpected header")
    line = f"VELOX_RUN={token} VELOX_EARLY={token}".encode()
    return plain[:44]+line+plain[44+len(line):]


def trace_check(trace, smc, early):
    rows = [tuple(int(v, 16) for v in m.groups()) for m in reset_probe.REGISTERS.finditer(trace)]
    calls = [row[1:] for row in rows if row[0] == smc]
    require(calls and calls[-1] == (OFF, 0, 0, 0) and
            [c[0] for c in calls if c[0] in (OFF, reset_probe.RESET, reset_probe.RESET2)] == [OFF],
            "unexpected terminal power call")
    cpus = sum(c[0] == CPU_ON for c in calls)
    require(cpus == (0 if early else 3), f"unexpected CPU starts {cpus} early={early}")
    return dict(system_off=True, cpu_on_calls=cpus)


def validate(text, token, early):
    marker = "VELOX07 early PSCI off run="+token
    require(not any(x in text for x in ("Kernel panic", "Oops:", "BUG:", "early PSCI off returned")),
            "unexpected early error")
    if early:
        require(text.count(marker) == 1 and " as init process" not in text and
                "unpack rootfs" not in text and "smp: Brought up" not in text,
                "wrong shutdown stage")
    else:
        poweroff.check_start(text)
        unpacked(text)
        require("VELOX07 early" not in text and
                text.count("VELOX07 waffle pid1 root-ro worker-ready run="+token) == 1,
                "strict fallback changed")


def observe(load, smc, token, early):
    cmd = poweroff.command()+["-serial", "file:serial.log"]+load
    # Keep multi-line register dumps from different vCPUs from interleaving.
    cmd[cmd.index("tcg")] = "tcg,thread=single"
    proc = subprocess.run(cmd+["-qmp", "stdio", "-d", "cpu,int", "-dfilter", f"{smc:#x}+0x40",
                               "-D", "trace.log"], input=b'{"execute":"qmp_capabilities"}\n',
                          stdout=subprocess.PIPE, check=True, timeout=90)
    require(Path("trace.log").stat().st_size < 16 << 20, "excessive trace")
    trace = Path("trace.log").read_text(errors="replace")
    shutdown = poweroff.check_exit(proc.stdout, trace, early=early)
    text = Path("serial.log").read_text(errors="replace")
    validate(text, token, early)
    return dict(shutdown, **trace_check(trace, smc, early), before_unpack=early)


def silent(load):
    # Leave the simulated firmware seed and measured bootargs intact. The
    # randomized kernel address precludes the fixed-PC register filter.
    cmd = poweroff.command()+["-serial", "none"]+load
    proc = subprocess.run(cmd+["-qmp", "stdio", "-d", "int", "-D", "silent.log"],
                          input=b'{"execute":"qmp_capabilities"}\n', stdout=subprocess.PIPE,
                          check=True, timeout=90)
    trace = Path("silent.log").read_text(errors="replace")
    require(not any(f"on CPU {cpu}" in trace for cpu in (1, 2, 3)), "secondary CPU in early trace")
    return dict(poweroff.check_exit(proc.stdout, trace, early=True), serial=False,
                trace_args_added=False, register_call_verified=False)


def run():
    image = Path("/early/Image").read_bytes()
    require(b"VELOX07 early PSCI off run=" in image and
            b"Velox PID 1 unavailable, refusing fallback" in image, "missing gates")
    config = Path("/strict/derived.config").read_text()
    require(digest(config.encode()) == record("strict-target")["config_sha256"], "wrong config")
    report = dict(kernel_sha256=digest(image), kernel_bytes=len(image))
    stock = record("receipt")["partitions"]
    vendor = Path("/vendor_boot.img").read_bytes()
    require(digest(vendor) == stock["vendor_boot"]["sha256"], "wrong vendor")
    plain, transport = entry_payload.pack(Path("/boot.img").read_bytes(), image, report,
                                          record("fastboot"), stock["boot"])
    board = merged_board(record("boot-path"))
    poweroff.prepare(board)
    cfg = config_for("board", bootconfig(vendor), record("boot-path"))
    window, data, _ = fixture(record("window"), record("initrd-range"), ramdisk(vendor, "board"), cfg)
    Path("test.initrd").write_bytes(data)
    kernel, dtb, start, end = addresses(window)
    dispatch.entry(image, kernel, dtb)
    Path("entry.bin").write_bytes(dispatch.stub(kernel, dtb))
    require(image.count(reset_probe.SMC) == 1, "unexpected SMC wrapper")
    smc = reset_probe.LINK+image.index(reset_probe.SMC)
    prefix = cmdline.vendor_args(vendor)
    base, = board.strings(board.node("/chosen"), "bootargs")
    cases = {}
    for case in ("paired", "empty", "silent", "mismatch", "duplicate", "missing", "malformed"):
        token = secrets.token_hex(16)
        payload = tagged(plain, token)
        require(payload[4096:4096+len(image)] == image, "different kernel")
        line = cmdline.merge(prefix, payload[44:1580], "")
        early = "VELOX_EARLY="+token
        args = board_line(base, prefix, line, record("bootarg-layout"))
        budget = command_budget(config, args)
        if case == "mismatch":
            args = args.replace(early, early[:-1]+("1" if token[-1] == "0" else "0"))
        elif case == "malformed":
            args = args.replace(early, early[:-1]+"G")
        elif case == "duplicate":
            args += " "+early
        elif case == "missing":
            args = args.replace(early, "")
        # Only the virtual DT gets the serial trace and fixed kernel link address.
        tail = " nokaslr earlycon=pl011,mmio32,0x9000000 console=ttyAMA0 loglevel=7"
        require(budget["spare_bytes"] >= len(tail)+len(early)+1, "no room for trace")
        if case == "silent":
            tail = ""
        bounds = (0, 0) if case == "empty" else (start, end)
        raw = boot_tree(args+tail, *bounds, properties())
        Path("board.dtb").write_bytes(expand_tree(raw, record("boot-placement")["fdt_bytes"]))
        load = []
        for name, addr in (("/early/Image", kernel), ("board.dtb", dtb),
                           ("test.initrd", start), ("entry.bin", STUB)):
            if case == "empty" and name == "test.initrd":
                continue
            cpu = ",cpu-num=0" if addr == STUB else ""
            load += ["-device", f"loader,file={name},addr={addr:#x},force-raw=on{cpu}"]
        if case == "silent":
            cases[case] = silent(load)
        else:
            cases[case] = dict(observe(load, smc, token, case in ("paired", "empty")),
                               initrd_loaded=case != "empty")
    return dict(report, cases=cases, transport=transport, **budget, virtual_hardware=True,
                physical_poweroff_verified=False, native_boot_verified=False, flashable=False)


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
