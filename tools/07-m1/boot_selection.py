"""Offline review of the exact waffle OTA boot command. Never execute firmware."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import struct
import subprocess
import tempfile
import zipfile

from device import require
from extract import unpack
from kit import targets
from layout import layout
from rehearse import record

ABL = "27a2442b0db39a08791efae6dec836f9909fabb2e8753c73fe1bb1ba5982a04c"
PE = "4e27abf30d66eba24edb580394e162114af9d8cc9da961a771fb19fc489c1fb1"


def firmware(ota, receipt):
    with ota.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == receipt["zip_sha256"], "wrong OTA")
        with zipfile.ZipFile(stream) as archive, tempfile.TemporaryDirectory() as tmp:
            with archive.open("payload.bin") as src:
                magic, version, size, _ = struct.unpack(">4sQQI", src.read(24))
                require(magic == b"CrAU" and version == 2 and 0 < size <= 64 << 20, "payload header")
                parts = targets(src.read(size))
            require(parts.get("abl") == dict(size=278528, sha256=ABL), "unknown ABL")
            unpack(archive, parts, Path(tmp), abl_only=True)
            image = (Path(tmp) / "abl.img").read_bytes()
    require(hashlib.sha256(image).hexdigest() == ABL, "ABL mismatch")
    # Fixed offsets are valid only for this pinned firmware volume.
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
    raw = decoder.decompress(image[4216:], max_length=893129)
    require(decoder.eof and len(raw) == 893128 and raw[184:186] == b"MZ", "firmware volume")
    pe = raw[184:]
    require(hashlib.sha256(pe).hexdigest() == PE, "unreviewed application")
    return pe


def review(pe):
    # This PE has matching section file offsets and RVAs. Check command table
    # entries, direct branches and the version/ramdisk predicates from the review.
    for offset, name in ((632872, b"boot"), (633048, b"getvar:"), (633064, b"download:")):
        ptr, handler = struct.unpack_from("<QQ", pe, offset)
        require(pe[ptr:ptr+len(name)+1] == name + b"\0" and 4096 <= handler < 0x75000, "command table")
        if name == b"boot":
            require(handler == 0x25afc, "different boot handler")

    def branch(pc, target, link=True):
        op, = struct.unpack_from("<I", pe, pc)
        delta = ((op & 0x3ffffff) ^ 0x2000000) - 0x2000000
        require(op >> 26 == (37 if link else 5) and pc + 4 * delta == target, "branch mismatch")

    branch(0x25be0, 0x170a0)  # Conditional ClearUnbootable before image loading
    branch(0x1710c, 0x18b38)
    branch(0x18b44, 0x13ffc, False)
    branch(0x25bf8, 0x286b4)
    branch(0x286c4, 0x32944, False)
    branch(0x25c8c, 0x6cc4)
    require(b"CmdBoot: ClearUnbootable failed\0" in pe and
            b"Error writing primary GPT header:" in pe, "missing slot diagnostics")
    require(pe[0x8d9fe:0x8da12] == "init_boot\0".encode("utf-16le"), "init_boot name")
    for pc, word in ((0x32afc, 0x38428d09), (0x32b04, 0x7100111f),  # version at +40
                     (0x32b10, 0x3840cd09), (0x32b18, 0x340000a8),  # ramdisk size at +12
                     (0x32b20, 0x39117268), (0x6fe0, 0x39517268),   # flag +1116
                     (0x81a4, 0x39517268), (0x81b8, 0x54000048), (0x81bc, 0xaa1803fa)):
        require(struct.unpack_from("<I", pe, pc)[0] == word, "selector mismatch")


def assess(headers, members):
    init = headers["init_boot"]
    split = headers["boot"]["version"] >= 4 and init["version"] >= 4 and init["ramdisk_bytes"] > 0
    return dict(ota_abl_sha256=ABL, boot_handler_in_ota=True, slot_metadata_update_possible=True,
                split_header_conditions_met=split, stock_has_init="init" in members,
                stock_has_velox_init="velox-init" in members, installed_abl_match_verified=False,
                temporary_boot_verified=False, downloaded_ramdisk_delivery_verified=False)


def check(ota, images):
    receipt = record("receipt")
    headers = layout(receipt, images)
    review(firmware(ota, receipt))
    members = set()
    for name in ("vendor_boot", "init_boot"):
        with (images / (name + ".img")).open("rb") as src:
            src.seek(4096)
            blob = src.read(headers[name]["ramdisk_bytes"])
        raw = subprocess.check_output(["lz4", "-dc"], input=blob)
        names = subprocess.check_output(["bsdtar", "-tf", "-"], input=raw).decode().splitlines()
        members.update(n.removeprefix("./") for n in names)
    return assess(headers, members)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ota", type=Path)
    parser.add_argument("images", type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.ota, args.images), indent=2, sort_keys=True))
