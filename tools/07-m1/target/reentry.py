"""One QEMU reset between a pre-init panic and a fresh Velox entry."""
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


def selector(kernel, first, second):
    # QEMU-only AArch64 reset vector. Read the first virtual ramoops signature.
    # mov x5,#0x70000000; ldr w6,[x5]; cbnz w6,+48; nop
    code = struct.pack("<4I", 0xd2ae0005, 0xb94000a6, 0x35000186, 0xd503201f)
    return code + trampoline(kernel, first) + trampoline(kernel, second)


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
    kernel, dtb, ram, end = addresses(window)
    second = dtb + 0x100000
    require(args.endswith(" panic=1") and "console=ttyAMA0" not in args + forwarded,
            "unexpected reentry command")
    fault = args.removesuffix(" panic=1") + " rdinit=/missing"
    first_tree = reserve(boot_tree(fault, ram, end))
    next_tree = reserve(boot_tree(forwarded, ram, end), after_reset=True)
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
            result = validate(ring(0x70000000), ring(0x70400000), mode, label)
    return dict(result, events=events, virtual_hardware=True)
