"""Prepare a Linux-only RAM probe DTB from the pinned Debian PinePhone 1.2 DTB."""
import ctypes as c
from pathlib import Path

BOARD = b"pine64,pinephone-1.2\0pine64,pinephone\0allwinner,sun50i-a64\0"
UART = "/soc/serial@1c28000"
HOSTS = ("/soc/mmc@1c0f000", "/soc/mmc@1c10000", "/soc/mmc@1c11000")
BUILTIN = ("ARCH_SUNXI", "ARM64_4K_PAGES", "SUN50I_A64_CCU", "PINCTRL_SUN50I_A64",
           "OF", "SERIAL_8250", "SERIAL_8250_CONSOLE", "SERIAL_8250_DW",
           "BLK_DEV_INITRD", "RD_GZIP", "SYSFS", "DEVTMPFS")
lib = c.CDLL("libfdt.so.1")
lib.fdt_getprop.restype = c.c_void_p
lib.fdt_check_full.argtypes = [c.c_void_p, c.c_size_t]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_config(text):
    flags = set(text.splitlines())
    for flag in BUILTIN:
        require(f"CONFIG_{flag}=y" in flags, f"missing built-in {flag}")
    require("CONFIG_MMC_SUNXI=m" in flags, "expected modular MMC host")


class Tree:
    def __init__(self, raw):
        require(len(raw) >= 40 and int.from_bytes(raw[4:8], "big") == len(raw), "DTB size")
        require(lib.fdt_check_full(raw, len(raw)) == 0, "invalid DTB")
        self.buf = c.create_string_buffer(len(raw) + 1024)
        require(lib.fdt_open_into(raw, self.buf, len(self.buf)) == 0, "DTB copy")

    def node(self, path):
        index = lib.fdt_path_offset(self.buf, path.encode())
        require(index >= 0, path)
        return index

    def get(self, path, name):
        size = c.c_int()
        ptr = lib.fdt_getprop(self.buf, self.node(path), name.encode(), c.byref(size))
        require(ptr and size.value >= 0, path + "/" + name)
        return c.string_at(ptr, size.value)

    def set(self, path, name, value):
        rc = lib.fdt_setprop(self.buf, self.node(path), name.encode(), value, len(value))
        require(rc == 0, "cannot set " + path + "/" + name)

    def pack(self):
        require(lib.fdt_pack(self.buf) == 0, "packing DTB")
        return self.buf.raw[:int.from_bytes(self.buf.raw[4:8], "big")]

    def check(self, status):
        require(self.get("/", "compatible") == BOARD, "wrong board")
        require(self.get("/aliases", "serial0") == UART.encode() + b"\0", "wrong UART")
        require(self.get("/chosen", "stdout-path") == b"serial0:115200n8\0", "wrong console")
        require(self.get(UART, "compatible") == b"snps,dw-apb-uart\0"
                and self.get(UART, "status") == b"okay\0", "UART disabled")
        for i, path in enumerate(HOSTS):
            kind = b"emmc" if i == 2 else b"mmc"
            require(self.get(path, "compatible") == b"allwinner,sun50i-a64-" + kind + b"\0", path)
            require(self.get(path, "status") == status, path + " status")
        require(self.get(HOSTS[2], "non-removable") == b"" and
                self.get(HOSTS[2], "bus-width") == bytes.fromhex("00000008"), "eMMC identity")


def prepare(raw):
    tree = Tree(raw)
    tree.check(b"okay\0")
    for path in HOSTS:
        tree.set(path, "status", b"disabled\0")
    result = tree.pack()
    Tree(result).check(b"disabled\0")
    return result


if __name__ == "__main__":
    check_config(Path("config").read_text())
    Path("pinephone-ram.dtb").write_bytes(prepare(Path("pinephone-1.2.dtb").read_bytes()))
    print("PinePhone 1.2 DTB verified, UART0 enabled, three MMC hosts disabled")
