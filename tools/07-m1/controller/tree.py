"""Apply pinned overlays to copies in RAM, using libfdt from the offline builder."""
import ctypes as c
from pathlib import Path
import struct

lib = c.CDLL('libfdt.so.1')
lib.fdt_getprop.restype = c.c_void_p
lib.fdt_check_full.argtypes = [c.c_void_p, c.c_size_t]
lib.fdt_strerror.restype = c.c_char_p


def checked(code):
    if code < 0:
        raise ValueError(lib.fdt_strerror(code).decode())
    return code


class Tree:
    def __init__(self, path):
        raw = Path(path).read_bytes()
        checked(lib.fdt_check_full(raw, len(raw)))
        self.buf = c.create_string_buffer(len(raw) + 2**21)
        checked(lib.fdt_open_into(raw, self.buf, len(self.buf)))

    def prop(self, node, name):
        n = c.c_int()
        p = lib.fdt_getprop(self.buf, node, name.encode(), c.byref(n))
        if not p:
            if n.value != -1:
                checked(n.value)
            return None
        return c.string_at(p, n.value)

    def strings(self, node, name):
        value = self.prop(node, name)
        return [] if not value else value.rstrip(b'\0').decode().split('\0')

    def cells(self, node, name):
        values = self.prop(node, name) or b''
        return list(struct.unpack('>' + 'I' * (len(values) // 4), values))

    def path(self, node):
        buf = c.create_string_buffer(1024)
        checked(lib.fdt_get_path(self.buf, node, buf, len(buf)))
        return buf.value.decode()

    def node(self, path):
        return checked(lib.fdt_path_offset(self.buf, path.encode()))

    def nodes(self):
        index = -1
        while True:
            index = lib.fdt_next_node(self.buf, index, None)
            if index == -1:
                return
            yield checked(index)

    def apply(self, overlay):
        checked(lib.fdt_overlay_apply(self.buf, overlay.buf))
        checked(lib.fdt_check_full(self.buf, len(self.buf)))

    def disable(self, path):
        checked(lib.fdt_setprop(self.buf, self.node(path), b'status', b'disabled\0', 9))

    def resolve(self, path, prop, count):
        refs = self.cells(self.node(path), prop)
        if len(refs) != count or len(set(refs)) != count:
            raise ValueError('unexpected references ' + prop)
        return [self.path(checked(lib.fdt_node_offset_by_phandle(self.buf, c.c_uint(n)))) for n in refs]

    def status(self, path):
        return self.strings(self.node(path), 'status') or ['okay']

    def peripheral(self, path):
        checked(lib.fdt_setprop(self.buf, self.node(path), b'dr_mode', b'peripheral\0', 11))

    def validate(self):
        checked(lib.fdt_pack(self.buf))
        size = struct.unpack_from('>I', self.buf, 4)[0]
        checked(lib.fdt_check_full(self.buf, size))

    def properties(self, node):
        lib.fdt_getprop_by_offset.restype = c.c_void_p
        offset = lib.fdt_first_property_offset(self.buf, node)
        while offset != -1:
            name, size = c.c_char_p(), c.c_int()
            if not lib.fdt_getprop_by_offset(self.buf, checked(offset), c.byref(name), c.byref(size)):
                checked(size.value)
                raise ValueError('invalid property')
            yield name.value.decode()
            offset = lib.fdt_next_property_offset(self.buf, offset)

    def high_speed(self, path):
        checked(lib.fdt_setprop(self.buf, self.node(path), b'maximum-speed', b'high-speed\0', 11))
