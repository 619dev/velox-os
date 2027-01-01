# SPDX-License-Identifier: AGPL-3.0-only
"""Reopen the private dual-entry image and exercise Recovery at modeled addresses."""
import json
from pathlib import Path
import re
import struct

from builtin.check import digest
from controller.ramdisk_scope import entries
from device import require
from modified_init import decode
from target import poweroff
from target.fixture import merged_board
from target.generic_entry import inputs, PAGE, SIZE
from target.handoff import word
from target.iris import FILES
from target.panel_candidate import check_program, key_program, rebind_program
from target.recovery_order import combine
from target.recovery_placement import replay


def unpack(image, session, version):
    size = word(image, 12)
    head = struct.pack("<8s9I", b"ANDROID!", 0, size, version, 1584, 0, 0, 0, 0, 4)
    require(len(image) == SIZE and 0 < size <= SIZE-3*PAGE and image[:PAGE] == head.ljust(PAGE, b"\0")
            and not any(image[PAGE+size:]), "different route image layout")
    label = session.get("label")
    require(isinstance(label, str) and re.fullmatch("[a-f0-9]{32}", label)
            and session == dict(label=label, image_sha256=digest(image)), "different route session")
    fmt, raw = decode(image[PAGE:PAGE+size])
    require(fmt == "legacy-lz4", "different route compression")
    return raw


def check(image, session, version, stock, record):
    raw = unpack(image, session, version)
    files = dict(entries(raw))
    program = files[b"init"]
    check_program(program)
    key_program(program, True)
    rebind_program(program, True)
    require(session["label"].encode() in program and b"VXRECOVERY rejected" in program
            and b"/orig\0" in program, "different routed program")
    panel = files[b"panel.ko"]
    require(digest(panel) == record("panel-retained-candidate")["embedded"]["module_sha256"], "wrong panel")
    firmware = {name: files[b"lib/firmware/"+name.encode()] for name in FILES}
    expected = {name: h for h, name in (line.split() for line in
                Path(__file__).with_name("iris.sha256").read_text().splitlines())}
    require({name: digest(blob) for name, blob in firmware.items()} == expected,
            "different route firmware")
    original = decode(stock[PAGE:PAGE+word(stock, 12)])[1]
    require(raw == combine(original, program, panel=panel, firmware=firmware), "different route archive")
    return raw


def run():
    record, boot, vendor, kernel, _, version = inputs()
    stock = Path("/init_boot.img").read_bytes()
    require(digest(stock) == record("receipt")["partitions"]["init_boot"]["sha256"], "wrong original")
    image = Path("/init_boot.route.lab.img").read_bytes()
    session = json.loads(Path("/session.json").read_text())
    raw = check(image, session, version, stock, record)
    Path("Image").write_bytes(kernel)
    poweroff.prepare(merged_board(record("boot-path")))
    report = replay(boot, vendor, Path("/recovery.img").read_bytes(), image, raw)
    report.update(session_matches=True, archive_reassembled=True, signed=False)
    Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    run()
