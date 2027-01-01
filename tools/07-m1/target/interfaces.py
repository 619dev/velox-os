"""Read AArch64 modversion records. No module is ever inserted into a kernel."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from device import require
from usb_report import USB, dependencies, module


def imports(raw):
    require(raw and len(raw) % 64 == 0, "malformed ARM64 modversion table")
    result = {}
    for crc, field in struct.iter_unpack("<Q56s", raw):
        name, sep, _ = field.partition(b"\0")
        require(name and sep and crc <= 0xffffffff, "invalid modversion")
        key = name.decode("ascii")
        require(key not in result, "duplicate import " + key)
        result[key] = crc
    require("module_layout" in result, "no layout version")
    return result


def inspect_module(path):
    from elftools.elf.elffile import ELFFile

    with path.open("rb") as stream:
        elf = ELFFile(stream)
        require(elf["e_machine"] == "EM_AARCH64" and elf["e_type"] == "ET_REL"
                and elf.elfclass == 64 and elf.little_endian, "unexpected module type")
        metadata = elf.get_section_by_name(".modinfo").data().split(b"\0")
        versions = [s.split(b"=", 1)[1].decode("ascii") for s in metadata if s.startswith(b"vermagic=")]
        require(len(versions) == 1, "missing or duplicate vermagic")
        required = imports(elf.get_section_by_name("__versions").data())
        exported = {}
        # __crc_* values in these relocatable objects are offsets into __kcrctab*.
        tables = {i: sec.data() for i, sec in enumerate(elf.iter_sections())
                  if sec.name in ("__kcrctab", "__kcrctab_gpl")}
        if tables:
            symtab = elf.get_section_by_name(".symtab")
            names = symtab.stringtable.data()
            for off, _, _, idx, value, _ in struct.iter_unpack("<IBBHQQ", symtab.data()):
                if idx in tables and names.startswith(b"__crc_", off):
                    key = names[off+6:names.index(b"\0", off)].decode("ascii")
                    require(key not in exported and value % 4 == 0, "duplicate or unaligned export")
                    exported[key] = struct.unpack_from("<I", tables[idx], value)[0]
            require(len(exported) * 4 == sum(map(len, tables.values())), "unresolved export records")
        return dict(required=required, exported=exported, vermagic=versions[0])


def inventory(vendor, *, inspect=inspect_module):
    record = Path("/record")
    expected = json.loads((record / "receipt.json").read_text())["partitions"]["vendor_boot"]
    require(hashlib.sha256(vendor).hexdigest() == expected["sha256"], "unexpected vendor_boot")
    size = int.from_bytes(vendor[24:28], "little")
    raw = subprocess.check_output(["lz4", "-dc"], input=vendor[4096:4096+size])
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run(["bsdtar", "-xf", "-", "--no-same-owner", "--no-same-permissions",
                        "lib/modules/*.ko", "lib/modules/modules.dep", "lib/modules/modules.load"],
                       input=raw, check=True, cwd=directory)
        root = Path(directory) / "lib/modules"
        graph = (root / "modules.dep").read_text().splitlines()
        normal = {module(x) for x in (root / "modules.load").read_text().splitlines()}
        modules = {}
        for path in sorted(root.glob("*.ko")):
            key = module(path.name)
            require(not path.is_symlink() and key not in modules, "unexpected module path")
            modules[key] = inspect(path)
    sets = {"usb": dependencies(graph, USB), "ufs": dependencies(graph, {"ufs_qcom"}),
            "normal": dependencies(graph, normal), "all": set(modules)}
    require(sets["usb"] == set(json.loads((record / "usb.json").read_text())["vendor_usb_set"]),
            "USB closure changed")
    require(all(group <= sets["all"] for group in sets.values()), "module missing")
    return modules, sets


def kernel_exports(text):
    result = {}
    for line in text.splitlines():
        crc, name, provider, *_ = line.split()
        require(provider == "vmlinux" and name not in result, "unexpected core provider")
        result[name] = int(crc, 16)
    require("module_layout" in result, "incomplete kernel export table")
    return result


def compare(core, modules, group):
    providers = {}
    for key in sorted(group):
        for name, crc in modules[key]["exported"].items():
            providers.setdefault(name, []).append(crc)
    errors, counts = {}, {"kernel": 0, "peer": 0}
    for key in sorted(group):
        for name, wanted in modules[key]["required"].items():
            candidates = providers.get(name, []) + ([core[name]] if name in core else [])
            if candidates == [wanted]:
                counts["kernel" if name in core else "peer"] += 1
                continue
            reason = "missing" if not candidates else ("ambiguous" if len(candidates) > 1 else "mismatch")
            errors.setdefault(key, {}).setdefault(reason, []).append(name)
    return dict(modules=len(group), matching_references=counts, affected_modules=len(errors),
                errors=errors)


def audit(vendor, symvers):
    modules, groups = inventory(vendor)
    core = kernel_exports(symvers)
    return dict(kernel_exports=len(core), module_layout_crc=hex(core["module_layout"]),
                vermagic=sorted({m["vermagic"] for m in modules.values()}),
                groups={name: compare(core, modules, group) for name, group in groups.items()},
                driver_load_verified=False)


if __name__ == "__main__":
    modules, groups = inventory(Path("/vendor_boot.img").read_bytes())
    print({k: len(v) for k, v in groups.items()})
    print(sorted({m["vermagic"] for m in modules.values()}))
    print(sorted({hex(m["required"]["module_layout"]) for m in modules.values()}))
