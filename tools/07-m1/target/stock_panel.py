# SPDX-License-Identifier: AGPL-3.0-only
"""Test the internal-display-only module on the pinned stock kernel, on virt only."""
import gzip
import json
from pathlib import Path
import subprocess
import zlib

from controller.ramdisk_scope import entries

from builtin.check import digest
from device import require
from layout import aligned
from modified_init import decode
from ram.package import archive
from ram.start import bootconfig
from target.fixture import COMMAND
from target.generic_entry import PAGE, SIZE, pack_archive
from target.handoff import word
from target.init_boot import padded_ramdisk
from target.panel_lab import validate
from target.usb_entry import record


def prepare_iris():
    from target.iris import FILES
    proof = record("panel-retained-candidate")
    payload = Path("/candidate").read_bytes()
    require(digest(payload) == proof["transport"]["untagged_sha256"], "unexpected local payload")
    info = proof["embedded"]
    offset = PAGE + info["kernel_offset"]
    raw = gzip.decompress(payload[offset:offset+info["compressed_bytes"]])
    require(digest(raw) == info["archive_sha256"], "different embedded ramdisk")
    members = dict(entries(raw))
    expected = {name: h for h, name in (line.split() for line in
                Path(__file__).with_name("iris.sha256").read_text().splitlines())}
    require(expected.keys() == FILES.keys() and len(expected) == 6, "different Iris set")
    images, rows = {}, []
    for name, size in FILES.items():
        data = members[("lib/firmware/"+name).encode()]
        require(len(data) == size and digest(data) == expected[name], "different Iris file")
        images[name] = data
        rows.append('    {"/lib/firmware/%s", %d, 0x%08xu},' % (name, size, zlib.crc32(data)))
    Path("stock_iris.inc").write_text("\n".join(rows)+"\n")
    return images


def build(program, panel, version, firmware):
    raw = gzip.decompress(archive(program, generic=True, lab_panel=panel, iris=firmware))
    image = pack_archive(raw, version)
    size = word(image, 12)
    ram = image[PAGE:PAGE+size]
    require(decode(ram) == ("legacy-lz4", raw) and len(image) == SIZE and
            not any(image[PAGE+size:]), "different panel archive")
    free = SIZE-PAGE-aligned(size)
    require(free >= 2*PAGE, "no room for metadata")
    return image, ram, dict(archive_bytes=len(raw), compressed_bytes=size, free_bytes=free)


def replay(vendor, files, sequence, options, firmware):
    boot = Path("/boot.img").read_bytes()
    receipt = record("receipt")["partitions"]
    reference = record("panel-retained-lab")
    panel = Path("panel.ko").read_bytes()
    require(digest(boot) == receipt["boot"]["sha256"] and digest(vendor) == receipt["vendor_boot"]["sha256"]
            and sequence == reference["load_order"] and len(panel) == reference["stripped_bytes"],
            "different stock profile")
    Path("stock").write_bytes(boot[PAGE:PAGE+word(boot, 8)])
    program = Path("velox-init").read_bytes()
    image, ram, sizes = build(program, panel, word(boot, 16), firmware)
    cfg = bootconfig(vendor)
    fragment = vendor[PAGE:PAGE+word(vendor, 24)]
    combined, _ = padded_ramdisk(boot, image, fragment+ram, cfg)
    Path("stock.initrd").write_bytes(combined+cfg)
    cases = {}
    for case in ("selected", "unbound", "duplicate", "missing-provider"):
        log = Path("/proof", case+".log")
        args = "bootconfig console=ttyAMA0 ro panic=1 init=/init CASE="+case+" "+options[case]
        subprocess.run(COMMAND+["-kernel", "stock", "-initrd", "stock.initrd",
                               "-serial", "file:"+str(log), "-append", args], timeout=90, check=True)
        text = log.read_text(errors="replace")
        require("rdinit=" not in text, "unexpected init override")
        check_iris(text, damaged=False)
        cases[case] = validate(text, files, case, stock=True)
    damaged = dict(firmware)
    data = damaged["iris7.fw"]
    damaged["iris7.fw"] = data[:-1]+bytes([data[-1]^1])
    image, ram, _ = build(program, panel, word(boot, 16), damaged)
    combined, _ = padded_ramdisk(boot, image, fragment+ram, cfg)
    Path("stock.initrd").write_bytes(combined+cfg)
    log = Path("/proof/damaged.log")
    subprocess.run(COMMAND+["-kernel", "stock", "-initrd", "stock.initrd",
                           "-serial", "file:"+str(log), "-append",
                           "bootconfig console=ttyAMA0 ro panic=1 init=/init CASE=selected "+options["selected"]],
                   timeout=90, check=True)
    check_iris(log.read_text(errors="replace"), damaged=True)
    report = dict(sizes, damaged_rejected_before_load=True, cases=cases, entry="/init", kernel_source="12.11 boot",
                  retained_module=reference["module_sha256"], iris_included=True,
                  virtual_hardware=True, physical_binding_verified=False, device_boot_verified=False)
    Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")

def check_iris(text, *, damaged):
    outcome = "VXIRIS rejected" if damaged else "VXIRIS checked 6"
    require([s for s in text.splitlines() if s.startswith("VXIRIS ")] == [outcome] and
            text.count("Run /init as init process") == text.count("reboot: Power down") == 1 and
            text.index("Run /init as init process") < text.index(outcome) < text.index("reboot: Power down")
            and not any(x in text for x in ("Kernel panic", "Oops:", "BUG:", "WARNING:", "Decoding failed")),
            "wrong Iris outcome")
    if damaged:
        require([s for s in text.splitlines() if s.startswith("VXPANEL ")] == ["VXPANEL rejected"],
                "unexpected driver activity")
    elif "VXPANEL load " in text:
        require(text.index(outcome) < text.index("VXPANEL load "), "late Iris validation")
