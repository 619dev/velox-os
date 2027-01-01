# SPDX-License-Identifier: AGPL-3.0-only
"""Offline check of the reviewed splash DT updates and diagnostic module delta."""
import json
from pathlib import Path

from boot_selection import application
from builtin.check import digest
from device import require
from target.handoff import address, word
from target.interfaces import inspect_module
from target.usb_entry import record


def fields(pe):
    for offset, register, name in (
            (0x48d78, 0, "DisplaySplashBufferInfo"), (0x48ec8, 0, "DisplaySplashBufferInfo"),
            (0x48f90, 1, "/reserved-memory/splash_region"), (0x490bc, 1, "/soc/disp_rdump_region"),
            (0x48ff8, 2, "reg"), (0x490d0, 2, "reg"), (0x4add4, 2, "reg")):
        encoded = (name+"\0").encode("utf-16le" if register == 0 else "ascii")
        require(pe.startswith(encoded, address(pe, offset, offset+4, register)), "different splash field")
    size = address(pe, 0x48d84, 0x48d88, 3)
    data = address(pe, 0x48d70, 0x48d74, 25)
    require(int.from_bytes(pe[size:size+8], "little") == 12 and
            address(pe, 0x48ed0, 0x48ed4, 3) == size and address(pe, 0x48ed8, 0x48edc, 4) == data and
            address(pe, 0x48da8, 0x48dac, 24) == data+4 and address(pe, 0x49b58, 0x49b5c, 28) == data+8,
            "different variable layout")
    # The local FDT accessor returns a property header. Copies into its
    # value at +12 target cells 1 and 3 for splash, only cell 0 for dump.
    checks = {
        0x48d9c: 0x940008ad, 0x4b050: 0xf9402508, 0x48ee0: 0xf9402508, 0x48eec: 0xd63f0100,
        0x49018: 0x7100435f, 0x49064: 0x9100337a, 0x493dc: 0x9100437c,
        0x493e0: 0x97feec4a, 0x493ec: 0xaa1803e1, 0x493f0: 0x9400066f,
        0x49b60: 0x9100637b, 0x49b68: 0x97feea68, 0x49b74: 0xaa1c03e1,
        0x49b78: 0x9400048d, 0x49b80: 0x94000495,
        0x490e8: 0x7100211f, 0x490f0: 0x9100301a, 0x49444: 0x97feec31,
        0x49450: 0xaa1803e1, 0x49454: 0x94000656, 0x4945c: 0x9400065e, 0x4adac: 0x52800082,
    }
    require(all(word(pe, pc) == insn for pc, insn in checks.items()), "changed DT update")
    return dict(variable_bytes=12, splash_cells_updated=[1, 3], dump_cells_updated=[0],
                firmware_executed=False)


def compare(before, after):
    old = dict(before["required"])
    require(old.pop("memblock_free", None) is not None and dict(before, required=old) == after,
            "unexpected display ABI delta")


def audit():
    info = fields(application(Path("/abl.img").read_bytes()))
    modules = []
    for path, key in (("/old.ko", "panel-build"), ("/new.ko", "panel-retained-build")):
        require(digest(Path(path).read_bytes()) == record(key)["module_sha256"], "different module")
        modules.append(inspect_module(Path(path)))
    compare(*modules)
    layout = record("splash-layout")
    require(layout["relation"] == "same" and layout["dump_contained"] and
            (layout["splash_reg_bytes"], layout["dump_reg_bytes"]) == (16, 8) and
            (layout["splash_bytes"], layout["dump_bytes"]) == (43 << 20, 8 << 20), "different layout")
    return dict(info, removed_imports=["memblock_free"], other_interfaces_match=True,
                modeled_release_bytes=layout["splash_bytes"]-layout["dump_bytes"],
                retained_release_bytes=0, actual_release_observed=False, physical_display_verified=False)


if __name__ == "__main__":
    print(json.dumps(audit(), indent=2, sort_keys=True))
