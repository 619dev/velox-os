"""Verify a marker in QEMU's synthetic RAM console without a serial device."""
from pathlib import Path
import struct
import subprocess
import tempfile

from ram.verify import require
from ram.warm import reserve
from target.fixture import COMMAND
from target.cmdline import verify_guest
from target.outcomes import (COUNTDOWN, PREFIX, ROOT_PANIC, STOP_CPUS, STATUS, STRICT_STOP, console_filter,
                             root_fault_filter, verify_status)

MARKER = (PREFIX + STATUS["board"]).encode()
MISSING = (PREFIX + STATUS["missing-init"]).encode()
CONSOLE_SIZE = 0x40000


def unpack_console(zone):
    require(len(zone) == CONSOLE_SIZE, "truncated virtual console")
    signature, cursor, size = struct.unpack_from("<4sII", zone)
    data = zone[12:]
    require(signature == b"DBGC" and 0 < size <= len(data) and cursor < len(data),
            "invalid ramoops header")
    if size < len(data):
        require(size == cursor, "invalid partial ring")
        return data[:size]
    return data[cursor:] + data[:cursor]


def quiet(payload, args, mode, *, kernel="/target/Image", tree="/target/board.dtb"):
    # This address belongs to the QEMU fixture, never the phone.
    dt = reserve(Path(tree).read_bytes())
    Path("quiet.dtb").write_bytes(dt)
    return capture(["-kernel", kernel, "-dtb", "quiet.dtb", "-initrd", payload, "-append", args],
                   mode)


def capture_console(load, *, smc, reset=False, stale_receipt=False):
    shutdown = None
    require("-serial" not in load, "serial device in quiet run")
    from target import poweroff
    cmd = poweroff.command() if smc else COMMAND.copy()
    cmd[cmd.index("-machine") + 1] += ",memory-backend=ram"
    with tempfile.TemporaryDirectory() as folder:
        backing = Path(folder) / "virt.mem"
        cmd += ["-object", f"memory-backend-file,id=ram,size=2G,mem-path={backing},share=on",
                "-serial", "none"] + load
        if smc:
            shutdown = poweroff.observe(cmd, reset=reset)
        else:
            subprocess.run(cmd, timeout=90, check=True)
        with backing.open("rb") as f:
            f.seek(0x70000000 - 0x40000000)
            console = unpack_console(f.read(CONSOLE_SIZE))
            if stale_receipt:
                require(f.read(12) == struct.pack("<4sII", b"DBGC", 0, 0),
                        "unexpected write on stale request")
    return console, shutdown


def capture(load, mode, *, run_id=None, dropped_id=None, smc=False, timed=True, stale_receipt=False):
    console, shutdown = capture_console(load, smc=smc, reset=mode == "root-fault", stale_receipt=stale_receipt)
    from target.console_replay import validate
    if mode == "strict-stop" and smc:
        return strict_stop(console, shutdown, timed=timed)
    if mode == "root-fault" and smc:
        validate(console, CONSOLE_SIZE, "ambiguous", None)
        return fault_evidence(console, shutdown, timed=timed)
    validate(console, CONSOLE_SIZE, mode, run_id)
    result = evidence(console, mode, run_id)
    if smc:
        result["poweroff"] = shutdown
    # Exercise the on-device filter against the actual virtual ramoops ring.
    def category(label):
        return subprocess.run(["/bin/sh", "-c", console_filter(label)], input=console,
                              stdout=subprocess.PIPE, timeout=5, check=True).stdout
    require(category(run_id) == (mode + "\n").encode(), "Recovery filter disagrees with virtual console")
    if dropped_id is not None:
        require(run_id is None and category(dropped_id) == b"ambiguous\n", "dropped label accepted")
        result.update(run_id_matched=False, dropped_label_rejected=True)
    if smc:
        verify_guest(console, run_id, stale_receipt=stale_receipt)
        if stale_receipt:
            result["pmsg_empty"] = True
    if run_id is not None:
        result["guest_order_verified"] = True
        other = ("0" if run_id[0] != "0" else "1") + run_id[1:]
        require(category(other) == category(None) == b"ambiguous\n", "unbound or stale marker accepted")
        result.update(run_id_matched=True, different_id_rejected=True, unbound_rejected=True)
    return result


def evidence(console, mode, run_id=None):
    require(mode in STATUS, "unsupported silent case")
    verify_status(console.decode("utf-8", errors="replace"), mode, run_id)
    require(console.count(b"reboot: Power down") == 1 and
            not any(fault in console for fault in (b"Kernel panic", b"Oops:", b"BUG:", b"Decoding failed")),
            "unexpected RAM console result")
    result = dict(marker_count=console.count(MARKER), console_bytes=len(console), shutdown=True,
                  pid1_status=STATUS[mode])
    if mode == "missing-init":
        result["missing_init_count"] = console.count(MISSING)
    return result


def fault_evidence(console, reset, *, timed):
    require(reset == dict(terminal_psci_smc=True, qmp_reason="guest-reset"), "missing panic reset")
    return dict(fault_console(console, timed=timed), reset=reset)


def fault_console(console, *, timed):
    text = console.decode("utf-8", errors="replace")
    commands = [line.partition("Kernel command line: ")[2].split() for line in text.splitlines()
                if "Kernel command line: " in line]
    expected = ["rdinit=/velox-init", "init=/init", "panic=1", "rdinit=/missing"]
    if not timed:
        expected.remove("panic=1")
    require(len(commands) == 1 and [arg for arg in commands[0] if arg.startswith(
            ("rdinit=", "init=", "panic="))] == expected, "unexpected fault injection")
    require(text.count("Kernel panic") == text.count(ROOT_PANIC) == text.count(STOP_CPUS) == 1
            and text.index("Kernel command line: ") < text.index(ROOT_PANIC) < text.index(STOP_CPUS)
            and text.count("Rebooting in ") == int(timed)
            and (not timed or text.find(COUNTDOWN) > text.index(STOP_CPUS)), "unexpected panic sequence")
    for script, result in ((console_filter(), b"ambiguous\n"), (root_fault_filter(), b"root-mount-panic\n")):
        require(subprocess.check_output(["/bin/sh", "-c", script], input=console, timeout=5) == result,
                "unexpected Recovery fault classification")
    return dict(panic_argument_seconds=1 if timed else None,
                previous_pid1_category="ambiguous", previous_console_fault="root-mount-panic",
                virtual_hardware=True, native_boot_verified=False, android_return_verified=False)


def strict_stop(console, shutdown, *, timed):
    stop = STRICT_STOP.encode()
    off = b"reboot: Power down"
    lines = [line.split(b"Kernel command line: ", 1)[1].split()
             for line in console.splitlines() if b"Kernel command line: " in line]
    expected = [b"rdinit=/velox-init", b"init=/init"] + ([b"panic=1"] if timed else []) + [b"rdinit=/missing"]
    require(len(lines) == 1 and [arg for arg in lines[0] if arg.startswith(
            (b"rdinit=", b"init=", b"panic="))] == expected, "wrong strict fault arguments")
    require(shutdown == dict(qmp_reason="guest-shutdown", terminal_psci_smc=True)
            and console.count(stop) == console.count(off) == 1
            and console.index(b"Kernel command line: ") < console.index(stop) < console.index(off)
            and not any(x in console for x in (b" as init process", b"VELOX07 ", b"Kernel panic",
                        b"Oops:", b"BUG:", b"Decoding failed", b"Restarting system", b"VFS: Unable to mount")),
            "unexpected strict entry outcome")
    return dict(poweroff=shutdown, fallback_refused=True, pid1_started=False, explicit_timeout=timed)
