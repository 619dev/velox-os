"""Pack only a fresh DTB from the local QEMU generator, before digest pinning."""
import ctypes as c


def pack(path):
    raw = path.read_bytes()
    blob = c.create_string_buffer(raw)
    lib = c.CDLL("libfdt.so.1")
    lib.fdt_check_full.argtypes = [c.c_void_p, c.c_size_t]
    lib.fdt_pack.argtypes = [c.c_void_p]
    if lib.fdt_check_full(blob, len(raw)) or lib.fdt_pack(blob):
        raise ValueError("invalid generated tree")
    size = int.from_bytes(blob.raw[4:8], "big")
    if not 40 <= size <= len(raw) or lib.fdt_check_full(blob, size):
        raise ValueError("invalid packed tree")
    path.write_bytes(blob.raw[:size])
    print("DTB packed", len(raw), size)
