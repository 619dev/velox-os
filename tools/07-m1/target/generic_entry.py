# SPDX-License-Identifier: AGPL-3.0-only
"""Run the original kernel with a Velox-only v4 generic ramdisk. Offline only."""
import gzip
import hashlib
import json
from pathlib import Path
import stat
import struct
import subprocess

from boot_selection import application
from controller.ramdisk_scope import entries
from device import require
from layout import aligned, parse
from modified_init import decode, entries as metadata
from ram.package import archive
from ram.verify import audit
from ram.start import bootconfig, compress
from target.fixture import CASES, COMMAND, config_for, identity_tree, verify_board
from target.handoff import address, word
from target.init_boot import padded_ramdisk, review

PAGE = 4096
SIZE = 8 << 20


def recovery_order(pe):
    review(pe)
    require(pe.startswith(b"recovery\0", address(pe, 0x7224, 0x7228, 3)), "wrong recovery lookup")
    # Vendor end, conditional recovery copy, then the generic source and length.
    ops = (0xb94123e8, 0x39400a69, 0x8b080288, 0xf9002be8, 0x34000229, 0xb00004c8, 0x395ba908,
           0x340001c8, 0xb94127e2, 0x34000182, 0x94000817, 0xf94057e9, 0xb940fbea, 0xf9402bf7,
           0xf9400108, 0x8b0a0121, 0xaa1703e0, 0x940007d8, 0xb94127e8, 0x8b0802f7, 0xf9002bf7,
           0xf0000677, 0x913ca2f7, 0xb9410be9, 0xb94107e2, 0xf9402be0, 0xf94002e8, 0x8b090301, 0x940007cd)
    require(all(word(pe, 0x82b0+i*4) == op for i, op in enumerate(ops)), "different ramdisk copy order")


def pack(program, version):
    audit(gzip.decompress(archive(program)))
    return pack_archive(gzip.decompress(archive(program, generic=True)), version)


def pack_archive(raw, version):
    ram = compress(raw)
    head = struct.pack("<8s9I", b"ANDROID!", 0, len(ram), version, 1584, 0, 0, 0, 0, 4)
    require(PAGE+aligned(len(ram)) <= SIZE, "ramdisk too long")
    return (head.ljust(PAGE, b"\0")+ram).ljust(SIZE, b"\0")


def unpack(image, program, version):
    require(len(image) == SIZE and image == pack(program, version), "generic image changed")
    info = parse("init_boot", image[:PAGE], len(image))
    ram = image[PAGE:PAGE+info["ramdisk_bytes"]]
    fmt, raw = decode(ram)
    require(fmt == "legacy-lz4" and list(entries(raw)) == [
        (b"proc", b""), (b"dev", b""), (b"sys", b""), (b"dev/console", b""), (b"dev/kmsg", b""),
        (b"init", program)], "unreviewed init archive")
    return ram


def recovery_link():
    # Reproduce just the symlink. No Android program or target exists in this archive.
    raw = bytearray(gzip.decompress(archive(b"/system/bin/init")))
    pos = raw.index(b"init\0")-110
    require(raw[pos:pos+6] == b"070701", "unexpected link header")
    raw[pos+14:pos+22] = b"%08x" % (stat.S_IFLNK | 0o777)
    require(stat.S_ISLNK(metadata(bytes(raw))[b"init"][0]), "missing recovery link")
    return bytes(raw)


def inputs():
    def record(name):
        return json.loads(Path("/record", name+".json").read_text())

    def partition(name):
        data = Path("/"+name+".img").read_bytes()
        require(hashlib.sha256(data).hexdigest() == record("receipt")["partitions"][name]["sha256"],
                "wrong 12.11 image")
        return data

    recovery_order(application(Path("/abl.img").read_bytes()))
    boot, vendor, recovery = (partition(n) for n in ("boot", "vendor_boot", "recovery"))
    version = word(recovery, 16)
    require(not any(recovery[44:PAGE]) and version == word(boot, 16), "different v4 profile")
    kernel = boot[PAGE:PAGE+word(boot, 8)]
    Path("kernel").write_bytes(kernel)
    fragment = vendor[PAGE:PAGE+word(vendor, 24)]
    recovery_ram = recovery[PAGE:PAGE+word(recovery, 12)]
    recovery_raw = subprocess.check_output(["lz4", "-dc"], input=recovery_ram)
    recovery_files = dict(entries(recovery_raw))
    require(stat.S_ISLNK(metadata(recovery_raw)[b"init"][0]), "wrong recovery entry type")
    require(recovery_files.get(b"init") == b"/system/bin/init", "different recovery entry")
    return record, boot, vendor, kernel, fragment, version


def compile_init(*flags):
    subprocess.run(["gcc", *flags, "-DVELOX_WAFFLE_PROBE", "-DVELOX_GENERIC_INIT", "-std=c11", "-Wall",
                    "-Wextra", "-Werror", "-Os", "-static", "-s", "-Wl,--build-id=none",
                    "/project/platform/oneplus12/ram/start.c", "-o", "probe"], check=True)
    return Path("probe").read_bytes()


def run():
    record, boot, vendor, kernel, fragment, version = inputs()
    program = compile_init()
    image = pack(program, version)
    ram = unpack(image, program, version)
    wrapped = Path("/envelope.img").is_file()
    if wrapped:
        from init_envelope import validate
        candidate = Path("/envelope.img").read_bytes()
        validate(candidate, image)
        require(hashlib.sha256(candidate).hexdigest() == record("init-envelope")["image_sha256"],
                "unreviewed envelope")
        image = candidate
        ram = image[PAGE:PAGE+word(image, 12)]
    board = record("boot-path")
    merged = identity_tree(board)
    args = vendor[28:2076].split(b"\0", 1)[0].decode("ascii") + " console=ttyAMA0 ro panic=1"
    require("init=" not in args, "unexpected init override")
    if wrapped:
        from target.generic_direct import replay
        result = replay(record, merged, board, kernel, boot, vendor, image, fragment, ram)
        Path("generic-direct.json").write_text(json.dumps(result, indent=2)+"\n")
    earlier = compress(recovery_link())
    cases = dict(CASES, recovery_first="board checks complete", vendor="reject vendor")
    for mode in cases:
        setup = mode if mode in CASES else "board"
        config = config_for(setup, bootconfig(vendor), board)
        prefix = fragment + (earlier if mode == "recovery_first" else b"")
        combined, _ = padded_ramdisk(boot, image, prefix+ram, config)
        if mode == "vendor":
            combined = combined[len(fragment):]
        Path("ram").write_bytes(combined+config)
        log = Path(mode+".log")
        subprocess.run(COMMAND+["-kernel", "kernel", "-initrd", "ram", "-append", args,
                               "-dtb", "other.dtb" if mode == "wrong-soc" else "board.dtb",
                               "-serial", "file:"+str(log)], timeout=90, check=True)
        text = log.read_text(errors="replace")
        require("rdinit=" not in text, "kernel command overrides init")
        verify_board("board" if mode == "recovery_first" else mode, text, entry="/init")
    Path("init_boot.lab.img").write_bytes(image)
    result = dict(kernel_source="12.11 boot", image_bytes=len(image), ramdisk_bytes=len(ram),
                  image_sha256=hashlib.sha256(image).hexdigest(), cases=cases,
                  entry="/init", rdinit_override=False, recovery_order_fixture="symlink_only",
                  signed=False, phone_contacted=False, device_boot_verified=False)
    if wrapped:
        result["envelope_verified"] = True
    Path("envelope-lab.json" if wrapped else "generic-lab.json").write_text(json.dumps(result, indent=2)+"\n")


if __name__ == "__main__":
    run()
