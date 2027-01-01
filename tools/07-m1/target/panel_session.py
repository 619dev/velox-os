# SPDX-License-Identifier: AGPL-3.0-only
"""Match a local default-init display build with its private observation label."""
import argparse
import gzip
import json
from pathlib import Path
import struct

from builtin.check import digest
from controller.ramdisk_scope import entries
from device import require
from modified_init import decode
from ram.package import archive
from ram.verify import audit
from rehearse import record
from target.generic_entry import PAGE, SIZE
from target.iris import FILES
from target.outcomes import run_suffix
from target.panel_candidate import check_program, key_program, rebind_program


def check(image, session):
    require(set(session) == {"label", "image_sha256"} and run_suffix(session["label"]) and
            len(image) == SIZE and digest(image) == session["image_sha256"], "different display build")
    length, = struct.unpack_from("<I", image, 12)
    header = struct.pack("<8s9I", b"ANDROID!", 0, length, 536871334, 1584, 0, 0, 0, 0, 4)
    require(0 < length <= SIZE-3*PAGE and image[:PAGE] == header.ljust(PAGE, b"\0")
            and not any(image[PAGE+length:]), "unexpected init_boot layout")
    fmt, raw = decode(image[PAGE:PAGE+length], limit=SIZE)
    files = dict(entries(raw))
    init = files.get(b"init", b"")
    module = files.get(b"panel.ko", b"")
    require(fmt == "legacy-lz4" and init.count(session["label"].encode()+b"\0") == 1 and
            b"reject Iris firmware\0" in init and b"VELOX07 panel stage %s run=%s" in init and
            digest(module) == record("panel-retained-candidate")["embedded"]["module_sha256"],
            "wrong display entry or driver")
    check_program(init)
    key_program(init, True)
    rebind_program(init, True)
    audit(gzip.decompress(archive(init)))
    firmware = {name: files.get(b"lib/firmware/"+name.encode(), b"") for name in FILES}
    expected = {name: h for h, name in (line.split() for line in
                Path(__file__).with_name("iris.sha256").read_text().splitlines())}
    require({name:digest(blob) for name, blob in firmware.items()} == expected and
            raw == gzip.decompress(archive(init, generic=True, lab_panel=module, iris=firmware)),
            "different firmware or extra archive members")
    return session["label"]


def load(folder):
    return check((folder/"init_boot.panel.lab.img").read_bytes(),
                 json.loads((folder/"session.json").read_text()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    args = parser.parse_args()
    load(args.build)
    print(json.dumps(dict(session_matches=True, device_boot_verified=False, phone_contacted=False)))
