"""Run inside the offline builder. Only the QEMU UART uses stdin and stdout."""
import gzip
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

from boot_identity import properties
from layout import aligned
from builtin.check import digest
from ram.package import archive as overlay
from ram.start import bootconfig, compress
from ram.verify import require
from target import poweroff
from target.cmdline import vendor_args
from target.direct import addresses, boot_tree, STUB, trampoline
from target.fixture import config_for
from target.measured_initrd import fixture
from target.modified_replay import archive
from target.outcomes import run_suffix
from target.placement_replay import expand_tree


def record(name):
    return json.loads(Path(f"/record/{name}.json").read_text())


def usb_modules():
    files = {"cdc-acm.ko": "a59178abcbce93aa618aece0e78a6a33d2d98f247f3b66f59d8e8af258f8d545",
             "dummy_hcd.ko": "d323ef782d2f61cb031ab04c98f340eda1421df820552a0a9be482ab78460b51"}
    for name, expected in files.items():
        src = Path("/modules") / name
        require(not src.is_symlink() and digest(src.read_bytes()) == expected, "wrong USB module")
    return subprocess.check_output(["bsdtar", "--format", "newc", "-cf", "-", *files], cwd="/modules")


def launch(mode, token, profile):
    require(profile in ("uart", "suppliers", "strict-return", "strict-suppliers", "strict-usb"), "bad profile")
    usb = profile == "strict-usb"
    flags = ["-DVELOX_BOARD_USB_TEST"] if usb else []
    if profile in ("suppliers", "strict-suppliers"):
        from target.phy import MODULES, PROVIDERS, SUPPLIERS, CONTROLLER
        from target.stages import plan, header
        early = plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER)
        require(list(early) == record("phy")["early_order"], "changed supplier set")
        measured = None
        if profile == "strict-suppliers":
            measured = record("controller-trees"), record("usb-bindings")
            from target.stages import measured_plan
            from usb_rails import rail_header
            Path("rails.h").write_text(rail_header(record("usb-resources"), record("usb-rails")))
            early = measured_plan(early, record("usb-suppliers"))
            flags.append("-DVELOX_MEASURED_SUPPLIERS")
        Path("stages.h").write_text(header(early, CONTROLLER, record("crdroid-bindings"),
                                          record("usb-resources"), record("crdroid-pins"), measured=measured))
        flags += ["-DVELOX_BOARD_SUPPLIER_TEST", "-I/tmp"]
    elif mode == "wrong-model" and not usb:
        raise ValueError("virtual module control only")
    strict = usb or profile == "strict-return"
    modes = ("board", "wrong-slot", "storage", "wrong-model")
    if strict:
        modes += ("wrong-ack", "missing-ack", "wrong-return")
    if usb:
        modes += ("wrong-open", "missing-open", "wrong-close", "missing-close", "wrong-release", "missing-release")
    require(mode in modes and run_suffix(token), "bad case")
    vendor = Path("/vendor_boot.img").read_bytes()
    require(digest(vendor) == record("receipt")["partitions"]["vendor_boot"]["sha256"]
            and digest(Path("/Image").read_bytes()) == record(
                "strict-target" if strict or profile == "strict-suppliers" else "target")["kernel_sha256"], "wrong images")
    subprocess.run(["gcc", *flags, "-DVELOX_WAFFLE_PROBE", "-DVELOX_LIVE_UART_TEST", "-std=c11",
                    "-Wall", "-Wextra", "-Werror", "-Os", "-static", "-s", "-Wl,--build-id=none",
                    "/project/platform/oneplus12/ram/start.c", "-o", "probe"], check=True)
    extra = compress(gzip.decompress(overlay(Path("probe").read_bytes(), overlay=True)))
    if usb:
        extra += compress(usb_modules())
    config = config_for("wrong-slot" if mode == "wrong-slot" else "board", bootconfig(vendor), record("boot-path"))
    size = int.from_bytes(vendor[24:28], "little")
    generic = compress(archive(record("modified-init")["init_bytes"]))
    capacity = aligned(record("modified-init")["header"]["ramdisk_bytes"])
    require(len(extra) + len(generic) <= capacity, "overlay too large")
    padded = (extra + generic).ljust(capacity, b"\0")
    window, ramdisk, _ = fixture(record("window"), record("initrd-range"),
                                 vendor[4096:4096+size] + padded, config)
    Path("test.initrd").write_bytes(ramdisk)
    kernel, dtb, ram, end = addresses(window)
    args = vendor_args(vendor) + f" VELOX_RUN={token} loglevel=7 init=/init ro panic=0 console=ttyAMA0"
    if strict:
        request = token
        if mode == "wrong-return":
            request = ("0" if token[0] != "0" else "1") + token[1:]
        args += f" VELOX_RETURN={request}"
    tree = expand_tree(boot_tree(args, ram, end, properties()), record("boot-placement")["fdt_bytes"])
    require(dtb + len(tree) <= ram, "overlapping tree")
    if mode == "wrong-model":
        require(tree.count(b"linux,dummy-virt\0") == 1, "missing virtual model")
        tree = tree.replace(b"linux,dummy-virt\0", b"linux,other-virt\0")
    Path("board.dtb").write_bytes(tree)
    Path("entry.bin").write_bytes(trampoline(kernel, dtb))
    cmd = poweroff.command() + ["-serial", "stdio"]
    if mode == "storage":
        cmd += ["-blockdev", "driver=null-co,node-name=sentinel,size=16777216,read-only=on",
                "-device", "nvme,drive=sentinel,serial=velox-test"]
    for name, addr in (("/Image", kernel), ("board.dtb", dtb), ("test.initrd", ram), ("entry.bin", STUB)):
        cpu = ",cpu-num=0" if addr == STUB else ""
        cmd += ["-device", f"loader,file={name},addr={addr:#x},force-raw=on{cpu}"]
    if not strict and profile != "strict-suppliers":
        os.execvp(cmd[0], cmd)

    # Keep the monitor independent of the guest-controlled UART on stdio.
    monitor, endpoint = socket.socketpair()
    with monitor, endpoint:
        fd = endpoint.fileno()
        cmd += ["-chardev", f"socket,id=qmp,fd={fd}", "-mon", "chardev=qmp,mode=control",
                "-d", "int", "-D", "exceptions"]
        monitor.sendall(b'{"execute":"qmp_capabilities"}\n')
        subprocess.run(cmd, pass_fds=(fd,), check=True, timeout=40)
        endpoint.close()
        with monitor.makefile("rb") as stream:
            messages = stream.read(8192)
    with open("exceptions", "rb") as trace:
        trace.seek(max(0, trace.seek(0, 2) - 4096))
        result = poweroff.check_exit(messages, trace.read().decode(errors="replace"), reset=strict and mode == "board")
    print("VXEXIT", result["qmp_reason"], flush=True)


if __name__ == "__main__":
    launch(*sys.argv[1:])
