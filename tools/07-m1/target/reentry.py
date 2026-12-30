"""Two virtual entries separated by one guest-initiated reset."""
from pathlib import Path
import struct
import subprocess
import tempfile

from ram.verify import require
from ram.warm import reserve
from target import poweroff
from target.cmdline import verify_guest
from target.direct import STUB, addresses, boot_tree, trampoline
from target.outcomes import console_filter
from target.quiet import CONSOLE_SIZE, evidence, fault_console, unpack_console


def selector(kernel, first, second, *, next_kernel=None):
    # QEMU-only AArch64 reset vector. Read the first virtual ramoops signature.
    # mov x5,#0x70000000; ldr w6,[x5]; cbnz w6,+48
    # With a separate OTA kernel use a dedicated reserved flag (str w5,[x5]).
    last = 0xb90000a5 if next_kernel is not None else 0xd503201f
    code = struct.pack("<4I", 0xd2ae0005, 0xb94000a6, 0x35000186, last)
    return code + trampoline(kernel, first) + trampoline(next_kernel or kernel, second)


def validate(before, after, mode, label):
    require(mode in ("board", "missing-init") and label is not None, "invalid reentry case")
    fault = fault_console(before, timed=False)
    require(b"VELOX_RUN=" not in before, "second label in first boot")
    verify_guest(after, label)
    result = evidence(after, mode, label)
    for console, expected in ((before, "ambiguous"), (after, mode)):
        observed = subprocess.check_output(["/bin/sh", "-c", console_filter(label)],
                                           input=console, timeout=5)
        require(observed == (expected + "\n").encode(), "unexpected reentry category")
    return dict(first_fault=fault["previous_console_fault"], second_pid1=result["pid1_status"],
                second_label_matched=True, native_boot_verified=False, android_return_verified=False,
                independent_recovery_verified=False)


def run(window, args, forwarded, mode, label):
    require(args.endswith(" panic=1") and "console=ttyAMA0" not in args + forwarded,
            "unexpected reentry command")
    fault = args.removesuffix(" panic=1") + " rdinit=/missing"
    before, after, events = pair(window, fault, forwarded)
    return dict(validate(before, after, mode, label), events=events, virtual_hardware=True)


def pair(window, first, following, *, identity=None, size=None, pmsg=False):
    from target.placement_replay import expand_tree
    kernel, dtb, ram, end = addresses(window)
    second = dtb + 0x100000

    def tree(line, after_reset):
        require("console=ttyAMA0" not in line, "serial console in reset pair")
        raw = reserve(boot_tree(line, ram, end, identity), after_reset=after_reset,
                      pmsg_only=pmsg and not after_reset)
        return expand_tree(raw, size) if size is not None else raw

    first_tree = tree(first, False)
    next_tree = tree(following, True)
    code = selector(kernel, dtb, second)
    require(STUB + len(code) <= 0x70000000 and 0x70640000 <= kernel
            and dtb + len(first_tree) <= second and second + len(next_tree) <= ram,
            "overlapping virtual reentry layout")
    cmd = poweroff.command()
    cmd.remove("-no-reboot")
    cmd[cmd.index("-machine") + 1] += ",memory-backend=ram"
    with tempfile.TemporaryDirectory() as folder:
        backing = Path(folder) / "virt.mem"
        cmd += ["-object", f"memory-backend-file,id=ram,size=2G,mem-path={backing},share=on",
                "-serial", "none"]
        for name, addr, data in (("Image", kernel, None), ("test.initrd", ram, None),
                                 ("first.dtb", dtb, first_tree), ("second.dtb", second, next_tree),
                                 ("selector.bin", STUB, code)):
            path = Path(name)
            if data is not None:
                path = Path(folder) / name
                path.write_bytes(data)
            cpu = ",cpu-num=0" if addr == STUB else ""
            cmd += ["-device", f"loader,file={path},addr={addr:#x},force-raw=on{cpu}"]
        events = poweroff.observe(cmd, restart=True)
        with backing.open("rb") as f:
            def ring(address):
                f.seek(address - 0x40000000)
                return unpack_console(f.read(CONSOLE_SIZE))
            if pmsg:
                f.seek(0x70000000 - 0x40000000)
                first_data = f.read(0x200000)
            else:
                first_data = ring(0x70000000)
            return first_data, ring(0x70400000), events


def ready_pair(window, tagged, identity, size):
    from target.console_replay import replay
    first, current = tagged("ready-reset", request="match")
    second, following = tagged("ready-poweroff")
    require(current != following and first.endswith(" panic=1"), "invalid reset trial")
    first = first.removesuffix(" panic=1") + " panic=0"
    before, after, events = pair(window, first, second, identity=identity, size=size)
    verify_guest(after, following)
    evidence(after, "board", following)
    result = replay(before, CONSOLE_SIZE, current, restart=True)
    require(result["run_id_matched"] and result["previous_pid1_category"] == "board"
            and replay(after, CONSOLE_SIZE, following)["run_id_matched"]
            and not replay(before, CONSOLE_SIZE, following, restart=True)["run_id_matched"]
            and not replay(after, CONSOLE_SIZE, current, restart=True)["run_id_matched"]
            and not replay(before, CONSOLE_SIZE, current)["run_id_matched"],
            "unbound reset or reused console")
    return dict(events=events, first_ready_restart=True, second_ready_poweroff=True,
                stale_labels_rejected=True, virtual_hardware=True, native_boot_verified=False,
                android_return_verified=False)
