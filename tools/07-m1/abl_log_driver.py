# SPDX-License-Identifier: AGPL-3.0-only
"""Inspect the pinned vendor module without mounting or executing it."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import zipfile

from device import require
from ota_policy import check_debug_load_order, inflate, partition_image
from rehearse import record


def inspect(image):
    require(hashlib.sha256(image).hexdigest() ==
            "61d8e74ba22c32d668277611d0462e0fdf529e6cfe24219ae26b963e84338a1e", "wrong vendor_dlkm")
    # EROFS inode 330, one LZ4 block and a plain tail. Check the uncompressed module too.
    module = inflate(bytes(image[0x67000:0x68000])) + image[0x68000:0x68000+2757]
    require(hashlib.sha256(module).hexdigest() ==
            "7374b43b5a2c4c4626071e634c3051bee2ab2c426dabc154410271978d77c7a5", "wrong driver")
    # .text + 0x50: buffer + length, store a zero at -1 before seq_printf.
    require(struct.unpack_from("<6I", module, 0x1110+0x50) ==
            (0xf9400909, 0xf940010a, 0x8b0a0129, 0x381ff13f, 0xf9400902, 0x94000000),
            "unexpected proc show")
    check_debug_load_order(image)
    entries = inflate(bytes(image[0xaf5000:0xaf6000])).splitlines()
    listed = any(line.split(b"/")[-1].removesuffix(b".ko").replace(b"-", b"_") == b"bootloader_log"
                 for line in entries)
    return dict(module_in_vendor_dlkm=True, listed_in_vendor_dlkm_modules_load=listed,
                proc_show_stores_final_nul=True, runtime_binding_verified=False,
                manual_module_load_performed=False)


def run(path):
    with path.open("rb") as src:
        require(hashlib.file_digest(src, "sha256").hexdigest() == record("receipt")["zip_sha256"],
                "wrong OTA")
        src.seek(0)
        with zipfile.ZipFile(src) as archive, archive.open("payload.bin") as stream:
            magic, version, size, signatures = struct.unpack(">4sQQI", stream.read(24))
            require(magic == b"CrAU" and version == 2 and 0 < size <= 64 << 20, "payload header")
            image, _ = partition_image(stream, stream.read(size), 24+size+signatures,
                                       b"vendor_dlkm", 48820224)
    return inspect(image)


if __name__ == "__main__":
    require(len(sys.argv) == 2, "expected pinned OTA")
    print(json.dumps(run(Path(sys.argv[1])), indent=2))
