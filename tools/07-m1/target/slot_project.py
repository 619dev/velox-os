# SPDX-License-Identifier: AGPL-3.0-only
"""Trace the 11.7 hardware selector and kernel PCB getters without executing firmware."""
import hashlib
import io
import struct
import subprocess
import zlib

from device import require
from target.handoff import address, word

PROJECT = "37226f18c78c684608ba2dc4bf57e384f17d0a4cd13a0443408d93bd1d15ca73"


def project_module(raw):
    decoder = zlib.decompressobj(31)
    volume = decoder.decompress(raw[0x1924a0:0x2db004], 3883017)
    require(decoder.eof and not decoder.unused_data and len(volume) == 3883016, "different A volume")
    start, end = 0x14beac, 0x157eac
    image = volume[start:end]
    require(volume[start-4:start] == bytes.fromhex("04c00010") and
            volume.startswith("OplusProject\0".encode("utf-16le"), end+4) and
            hashlib.sha256(image).hexdigest() == PROJECT, "different A project module")
    return image


def instructions(data, pc, *expected):
    require(all(word(data, pc+i*4) == w for i, w in enumerate(expected)), "different project data path")


def getter(image, table, method):
    target, = struct.unpack_from("<Q", image, table+method)
    # LDR x8 from the SMEM cache, LDR w9 at a scaled offset, return via caller's pointer.
    instructions(image, target, 0xb0000048, 0xf941b108)
    load = word(image, target+8)
    require(load & 0xffc003ff == 0xb9400109, "unexpected project field load")
    instructions(image, target+12, 0xaa0003e8, 0xaa1f03e0, 0xb9000109, 0xd65f03c0)
    return ((load >> 10) & 4095)*4


def firmware_fields(abl, raw):
    image = project_module(raw)
    client = address(abl, 0x19a58, 0x19a78, 0)
    server = address(image, 0x1f14, 0x1f1c, 1)
    table = address(image, 0x1f18, 0x1f20, 2)
    guid = abl[client:client+16]
    require(len(guid) == 16 and any(guid) and image[server:server+16] == guid and table == 0xa020,
            "11.7 project service mismatch")
    # LocateProtocol, cached interface, output pointer and two indirect calls.
    instructions(abl, 0x19a5c, 0x90000533, 0x910cc273, 0xaa1f03e1, 0xaa1303e2)
    instructions(abl, 0x19a74, 0xf940a108, 0x912f6000, 0xd63f0100)
    instructions(abl, 0x19d88, 0x90000528, 0x910013e0, 0xf9419908, 0xd65f03c0)
    instructions(abl, 0x199e0, 0x940000ea, 0xf9400508, 0xd63f0100, 0xb94007e0)
    instructions(abl, 0x19b38, 0x94000094, 0xf9400d08, 0xd63f0100, 0xb94007e0)
    # Allocate a 100-byte record, look up item 135, cache its pointer on success.
    instructions(image, 0x1dd0, 0x528010e0, 0x52800c81, 0x910063a2, 0xf9400508, 0xd63f0100)
    instructions(image, 0x1e24, 0x528010e0, 0x910033e1, 0x910043e2, 0xf9400908, 0xd63f0100,
                 0xaa0003f3, 0xb4000160)
    instructions(image, 0x1e68, 0xf9400be8, 0xb0000049, 0xf901b128)
    instructions(image, 0x1f0c, 0x97ffff9f)
    instructions(image, 0x1f38, 0xf940a508, 0xd63f0100)
    return dict(smem_item=135, project_offset=getter(image, table, 8), pcb_offset=getter(image, table, 24))


def driver_fields(vendor):
    from controller.ramdisk_scope import entries
    from elftools.elf.elffile import ELFFile

    size = word(vendor, 24)
    archive = subprocess.check_output(["lz4", "-dc"], input=vendor[4096:4096+size], timeout=30)
    module, = [data for name, data in entries(archive) if name == b"lib/modules/oplus_bsp_boot_projectinfo.ko"]
    elf = ELFFile(io.BytesIO(module))
    require(elf["e_machine"] == "EM_AARCH64" and elf["e_type"] == "ET_REL", "unexpected module")
    symbols = elf.get_section_by_name(".symtab")
    code = elf.get_section_by_name(".text").data()
    relocs = {r["r_offset"]: (symbols.get_symbol(r["r_info_sym"]), r["r_addend"], r["r_info_type"])
              for r in elf.get_section_by_name(".rela.text").iter_relocations()}
    cache, = symbols.get_symbol_by_name("g_project")

    def reference(pc, kind):
        symbol, addend, typ = relocs[pc]
        require(typ == kind and symbol["st_shndx"] == cache["st_shndx"] and
                symbol["st_value"]+addend == cache["st_value"], "wrong project cache")

    call, = [pc for pc, (s, _, t) in relocs.items() if s.name == "qcom_smem_get" and t == 283]
    instructions(code, call-12, 0x12800000, 0x528010e1, 0xf90003ff, 0x94000000)
    reference(88, 275)
    instructions(code, 88, 0x90000017)
    if call == 124:
        store, reg = 140, 0
    else:
        require(call == 172, "unknown project initializer")
        instructions(code, 204, 0xaa0003f3)
        store, reg = 240, 19
    reference(store, 286)
    instructions(code, store, 0xf90002e0 | reg)

    def offset(name):
        symbol, = symbols.get_symbol_by_name(name)
        pc = symbol["st_value"]
        require(elf.get_section(symbol["st_shndx"]).name == ".text", "wrong getter section")
        reference(pc+16, 275)
        reference(pc+20, 286)
        instructions(code, pc+16, 0x90000008, 0xf9400108, 0xb4000068)
        load = word(code, pc+28)
        require(load & 0xffc003ff == 0xb9400100, "wrong kernel getter load")
        return ((load >> 10) & 4095)*4

    return dict(smem_item=135, project_offset=offset("get_project"), pcb_offset=offset("get_PCB_Version"))


def compare(firmware, a, b):
    require(firmware == a == b == dict(smem_item=135, project_offset=4, pcb_offset=64),
            "UEFI and kernel project fields differ")
    return dict(**firmware, both_vendor_drivers_match=True, cross_boot_value_verified=False)
