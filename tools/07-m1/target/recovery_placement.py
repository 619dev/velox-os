# SPDX-License-Identifier: AGPL-3.0-only
"""Bound the full Recovery copy and replay it in anonymous QEMU RAM."""
import hashlib
from pathlib import Path
import stat
import struct
import subprocess

from boot_identity import properties
from boot_selection import application
from controller.ramdisk_scope import entries
from device import require
from layout import aligned
from modified_init import decode, entries as metadata
from ram.start import bootconfig, compress
from target import direct, poweroff, recovery_service as service
from target.fixture import config_for
from target.generic_direct import command, full_config
from target.generic_entry import PAGE, SIZE, recovery_order
from target.handoff import word
from target.image_v4 import arm64
from target.init_boot import padded_ramdisk
from target.placement import bounds, fallback
from target.placement_replay import expand_tree
from target.usb_entry import record


def review(pe):
    recovery_order(pe)
    # After the recovery lookup, read little-endian ramdisk_size at +12.
    # The outlined helper stores it unrounded at sp+292. The generic
    # length (sp+260) is already page-rounded by the split-image path.
    code = {
        0x722c: (0x9105a3e1, 0x910a03e2, 0x94000c36, 0xb4001900),
        0x7558: (0xf9407b88, 0xf9410789, 0xa90aa7e8, 0x3840cd09, 0x94000afe, 0xf9407f89, 0x94000b0b),
        0xa160: (0x3940050a, 0x39400d0b, 0x39400908, 0x2a0a2129, 0x53103d08, 0x2a0b6108,
                 0x2a090108, 0xd65f03c0),
        0xa19c: (0xf9408b8a, 0xb90127e8),
        0x76b4: (0xb94123e8, 0xb94127e9, 0xb94107ea, 0xb940fbeb, 0x0b080148, 0x0b0b0129,
                 0x4b0b03ea, 0x0b090108, 0x51000508, 0x0a0a0108, 0xa94ba7ea, 0x0b0b0108,
                 0xcb080128, 0x11480169, 0xcb090109, 0xeb0a013f, 0xa90ca7e8, 0x54000429),
        0x81c0: (0xb94107e8, 0xb94127e9, 0xf94067f4, 0x0b160108, 0x0b090115),
    }
    require(all(word(pe, pc+4*i) == op for pc, ops in code.items() for i, op in enumerate(ops)),
            "different Recovery size path")


def geometry(vendor, recovery, generic, config, footprint, tree, span):
    require(all(type(n) is int and n > 0 for n in (vendor, recovery, generic, config, tree, footprint))
            and generic <= SIZE-3*PAGE, "invalid copy inputs")
    count = vendor+recovery+aligned(generic)
    plan = bounds(*span, footprint, count, config, tree)
    return dict(plan, combined_bytes=count, initrd_bytes=count+config)


def overlay(raw, listing):
    # Add only a single regular file to the disposable lab archive. The
    # vendor fragment already created lib/modules. Never export this image.
    name = service.MODULES+b"\0"
    end = raw.rindex(b"TRAILER!!!\0")-110
    require(end % 4 == 0 and raw[end:end+6] == b"070701", "invalid archive boundary")
    mode = stat.S_IFREG | 0o644
    fields = (end+1, mode, 0, 0, 1, 0, len(listing), 0, 0, 0, 0, len(name), 0)
    entry = b"070701"+b"".join(b"%08x" % n for n in fields)+name
    entry += bytes(-len(entry) % 4)+listing+bytes(-len(listing) % 4)
    result = raw[:end]+entry+raw[end:]
    result += bytes(-len(result) % 512)
    before = metadata(raw)
    require(service.MODULES not in before, "existing Recovery override")
    before[service.MODULES] = (mode, len(listing), hashlib.sha256(listing).digest())
    require(metadata(result) == before, "unexpected overlay changes")
    return result


def variant(image, merged, vendor_raw):
    listing = dict(entries(service.adjusted(vendor_raw)))[service.MODULES]
    raw = overlay(merged, listing)
    # Keep the first block intact. Encode the test entry and trailer as
    # a third high-compression block within the final page's free space.
    split = merged.rindex(b"TRAILER!!!\0")-110
    extra = subprocess.check_output(["lz4", "-l", "-12", "-c"], input=raw[split:])
    require(raw[:split] == merged[:split] and SIZE < split < 2*SIZE and
            extra[:4] == image[PAGE:PAGE+4], "unexpected test archive")
    ram = compress(raw[:SIZE])+compress(raw[SIZE:split])[4:]+extra[4:]
    require(decode(ram)[1] == raw and aligned(len(ram)) == aligned(word(image, 12)),
            f"simulation changed aligned copy: {len(ram)} vs {word(image, 12)}")
    return image[:12]+struct.pack("<I", len(ram))+image[16:PAGE]+ram.ljust(SIZE-PAGE, b"\0")


def replay(boot, vendor, recovery, image, merged):
    abl = Path("/abl.img").read_bytes()
    review(application(abl))
    window = record("window")
    base = int(window["kernel_base"], 16)
    limit = int(window["window_end_exclusive"], 16)
    kernel = boot[PAGE:PAGE+word(boot, 8)]
    footprint = arm64(kernel)
    require(base+footprint == int(window["ota"]["kernel_end_exclusive"], 16)
            and 0x71200000 <= base < limit <= 0xc0000000 and Path("Image").read_bytes() == kernel,
            "unexpected kernel placement")
    fragment = vendor[PAGE:PAGE+word(vendor, 24)]
    prefix = recovery[PAGE:PAGE+word(recovery, 12)]
    tree = record("boot-placement")["fdt_bytes"]
    cfg = full_config(config_for("board", bootconfig(vendor), record("boot-path")), record("boot-identity"))
    inputs = (len(fragment), len(prefix), word(image, 12), len(cfg), footprint, tree)
    dynamic = geometry(*inputs, (0, limit-base))
    small = geometry(*inputs, fallback(abl))
    dtb, ram = base+dynamic["dtb_offset"], base+dynamic["ramdisk_offset"]
    end = ram+dynamic["initrd_bytes"]
    args = command(vendor, record("early-args"))+" console=ttyAMA0 printk.devkmsg=on loglevel=8"
    raw = direct.boot_tree(args, ram, end, properties())
    Path("source.dtb").write_bytes(raw)
    service.model("source.dtb")
    Path("direct.dtb").write_bytes(expand_tree(Path("providers.dtb").read_bytes(), tree))
    Path("entry.bin").write_bytes(direct.trampoline(base, dtb))
    load = direct.loaders(base, dtb, ram, storage=False)
    vendor_raw = subprocess.check_output(["lz4", "-dc"], input=fragment)
    test = variant(image, merged, vendor_raw)
    cases = {}
    for mode, current in (("devices", image), ("service", test)):
        generic = current[PAGE:PAGE+word(current, 12)]
        data, _ = padded_ramdisk(boot, current, fragment+prefix+generic, cfg)
        require(len(data)+len(cfg) == end-ram and data.startswith(fragment+prefix),
                "different ramdisk span")
        Path("test.initrd").write_bytes(data+cfg)
        log = Path("/proof", "direct-"+mode+".log")
        cmd = poweroff.command()+["-serial", "file:"+str(log)]+load
        service.observe(cmd, log, service=mode == "service")
        text = log.read_text(errors="replace")
        # After removing bootconfig Linux frees only complete initrd pages.
        freed_kib = (len(data)//PAGE)*(PAGE//1024)
        require(text.count("Load bootconfig: 1326 bytes 83 nodes") == 1 and
                text.count(f"Freeing initrd memory: {freed_kib}K") == 1, "unexpected kernel span")
        if mode == "service":
            service.check_modules(vendor_raw, text)
        cases[mode] = service.classify(text, mode, True)
    return dict(cases=cases, vendor_bytes=len(fragment), recovery_bytes=len(prefix),
                generic_bytes=word(image, 12), virtual_generic_bytes=word(test, 12),
                config_bytes=len(cfg), model_fdt_bytes=tree, dynamic=dynamic, fallback=small,
                fallback_boot_tested=False, physical_placement_verified=False, phone_contacted=False,
                service_list_omits=["gunyah_qcom.ko"], recovery_ui_verified=False)
