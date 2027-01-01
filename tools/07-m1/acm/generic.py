# SPDX-License-Identifier: AGPL-3.0-only
"""Check the exact USB lab build before passing its correlation label to the Mac receiver."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct

from acm.live import label
from device import require
from modified_init import decode
from ram.package import archive
from ram.verify import audit
from target.entry_check import check_usb_binary
from target.generic_entry import PAGE, SIZE


def bind(image, program, session):
    require(set(session) == {"label", "image_sha256"}, "unexpected session record")
    token = label(session["label"])
    require(len(image) == SIZE and hashlib.sha256(image).hexdigest() == session["image_sha256"],
            "different USB lab image")
    n, = struct.unpack_from("<I", image, 12)
    header = struct.pack("<8s9I", b"ANDROID!", 0, n, 536871334, 1584, 0, 0, 0, 0, 4)
    require(0 < n <= SIZE-PAGE and image[:PAGE] == header.ljust(PAGE, b"\0")
            and not any(image[PAGE+n:]), "unexpected lab envelope")
    fmt, raw = decode(image[PAGE:PAGE+n])
    require(fmt == "legacy-lz4" and raw == gzip.decompress(archive(program, generic=True)),
            "different generic ramdisk")
    audit(gzip.decompress(archive(program)))
    check_usb_binary(program)
    require(program.count(token+b"\0") == 1, "different USB label")
    return session["label"]


def load(folder):
    return bind((folder/"init_boot.usb.lab.img").read_bytes(), (folder/"probe").read_bytes(),
                json.loads((folder/"session.json").read_text()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    load(parser.parse_args().build)
    print(json.dumps(dict(session_matches=True, phone_contacted=False, receipt_verified=False)))
