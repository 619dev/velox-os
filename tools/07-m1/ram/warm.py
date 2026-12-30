"""Add a simulated reserved RAM console to QEMU's own generated device tree."""
import ctypes as c
from pathlib import Path
import struct
import subprocess


def device_tree(command):
    subprocess.run(command + ["-machine", "dumpdtb=virt.dtb"], check=True, timeout=30)
    Path("warm.dtb").write_bytes(reserve(Path("virt.dtb").read_bytes()))


def reserve(raw, *, after_reset=False, pmsg_only=False, dynamic=None):
    lib = c.CDLL("libfdt.so.1")
    buf = c.create_string_buffer(len(raw) + 4096)

    def check(rc):
        if rc < 0:
            raise ValueError(f"libfdt error {rc}")
        return rc

    def prop(node, key, value):
        check(lib.fdt_setprop(buf, node, key, value, len(value)))

    check(lib.fdt_open_into(raw, buf, len(buf)))
    parent = check(lib.fdt_add_subnode(buf, 0, b"reserved-memory"))
    for key in (b"#address-cells", b"#size-cells"):
        prop(parent, key, struct.pack(">I", 2))
    prop(parent, b"ranges", b"")
    base = 0x70000000
    if dynamic is not None:
        # Reserve a separate reset selector word, independent of ramoops placement.
        if after_reset or pmsg_only:
            raise ValueError("incompatible dynamic layout")
        flag = check(lib.fdt_add_subnode(buf, parent, b"selector@70000000"))
        prop(flag, b"reg", struct.pack(">QQ", base, 4096))
        node = check(lib.fdt_add_subnode(buf, parent, b"ramoops_region"))
        for key, value in dynamic.items():
            prop(node, key.encode(), value)
    else:
        if after_reset:
            # Preserve the first virtual console while Linux uses a fresh ring.
            previous = check(lib.fdt_add_subnode(buf, parent, b"previous@70000000"))
            prop(previous, b"reg", struct.pack(">QQ", base, 0x240000))
            base = 0x70400000
        node = check(lib.fdt_add_subnode(buf, parent, f"ramoops@{base:x}".encode()))
        prop(node, b"compatible", b"ramoops\0")
        prop(node, b"reg", struct.pack(">QQ", base, 0x200000 if pmsg_only else 0x240000))
        if not pmsg_only:
            prop(node, b"console-size", struct.pack(">I", 0x40000))
        prop(node, b"pmsg-size", struct.pack(">I", 0x200000))
    check(lib.fdt_pack(buf))
    size = struct.unpack_from(">I", buf, 4)[0]
    check(lib.fdt_check_full(buf, size))
    return buf.raw[:size]


def validate_warm(log):
    events = ["Run /init as init process", "VELOX07 warm restart requested",
              "Run /init as init process", "VELOX07 warm marker recovered", "reboot: Power down"]
    found = [s for line in log.splitlines() for s in set(events) if s in line]
    if found != events or any(s in log for s in ("Kernel panic", "Oops:", "BUG:", "VELOX07 reject")):
        raise ValueError("incomplete warm reboot evidence")


def run():
    cmd = ["qemu-system-aarch64", "-nodefaults", "-machine", "virt-9.2,gic-version=3",
           "-accel", "tcg", "-cpu", "cortex-a76", "-smp", "4", "-m", "2048", "-nic", "none",
           "-monitor", "none", "-display", "none"]
    device_tree(cmd)
    subprocess.run(cmd + ["-dtb", "warm.dtb", "-kernel", "gki", "-initrd", "combined",
                          "-serial", "file:warm.log", "-append",
                          "console=ttyAMA0 rdinit=/init ro panic=0 CASE=warm"],
                   check=True, timeout=35)
    validate_warm(Path("warm.log").read_text(errors="replace"))
