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
UEFI = "2e28901b7bf619ee364ad67373579c22ceedfafacb9049101f04da2bcc71fc7b"
XBL_CONFIG = "d87718dbe8756acfc074d7e8e32281d724959098eed7c2f8fa6c95f376858260"


OTA_EXTENTS = {"abl": (278528, ABL), "uefi": (3158016, UEFI), "xbl_config": (237568, XBL_CONFIG)}


def firmware_images(ota, receipt, *, include_config=False):
    with ota.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == receipt["zip_sha256"], "wrong OTA")
        with zipfile.ZipFile(stream) as archive, tempfile.TemporaryDirectory() as tmp:
            with archive.open("payload.bin") as src:
                magic, version, size, _ = struct.unpack(">4sQQI", src.read(24))
                require(magic == b"CrAU" and version == 2 and 0 < size <= 64 << 20, "payload header")
                parts = targets(src.read(size))
            names = ["abl", "xbl_config", "uefi"] if include_config else ["abl"]
            for name in names:
                size, sha = OTA_EXTENTS[name]
                require(parts.get(name) == dict(size=size, sha256=sha), "unknown " + name)
            unpack(archive, parts, Path(tmp), firmware=names)
            images = {name: (Path(tmp) / (name + ".img")).read_bytes() for name in names}
            for name, data in images.items():
                require(hashlib.sha256(data).hexdigest() == parts[name]["sha256"], "bad " + name)
            return images


def firmware(ota, receipt):
    return application(firmware_images(ota, receipt)["abl"])


def application(image):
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

    branch(0x25bd0, 0x135d0)
    branch(0x25be0, 0x170a0)  # Conditional ClearUnbootable before image loading
    branch(0x170f8, 0x18b10)
    branch(0x18b14, 0x15c8c, False)
    branch(0x15d34, 0x18a6c)
    branch(0x1710c, 0x18b38)
    branch(0x18b44, 0x13ffc, False)
    branch(0x14048, 0x18bcc)
    branch(0x18cc0, 0x18d40, False)
    review_table_guard(pe)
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


TABLE_BYTES = 0x8400
ENTRY_BYTES = 132


def review_table_guard(pe):
    # Pinned AArch64 application only. The two compared regions are in RAM.
    # Check the slot lookup, attribute operation, table addresses and equal exit.
    for offset, text in ((0x8dd8a, "boot"), (0x8d9c0, "boot_a"), (0x8ddc8, "boot_b")):
        raw = (text + "\0").encode("utf-16le")
        require(pe[offset:offset+len(raw)] == raw, "different slot names")
    words = {
        0x25bd4: 0x72001c1f, 0x25bdc: 0x540000c0,  # low byte zero skips the call
        0x15d30: 0x52801088, 0x15d38: 0x9b282400,  # index * 132
        0x18a6c: 0xd0000449, 0x18a70: 0x91352129,  # same working table
        0x17100: 0x29c62408, 0x17104: 0xd3607d29, 0x17108: 0x9248f929,
        0x18b38: 0xd360fd29, 0x18b3c: 0x29002408, 0x18b40: 0x52800020,
        0x14024: 0xd0000460, 0x14028: 0x91352000, 0x1402c: 0x52908002,
        0x14034: 0xf0000501, 0x14038: 0x91062021, 0x1404c: 0xb40037e0,
        0x18d5c: 0xf8408403, 0x18d60: 0xf8408424, 0x18d68: 0xca040066,
        0x18d70: 0xb4ffff67, 0x18db4: 0xcb44e060, 0x18db8: 0xd65f03c0,
        0x14764: 0xd65f03c0,
    }
    require(all(struct.unpack_from("<I", pe, pc)[0] == op for pc, op in words.items()),
            "unreviewed slot comparison")
    require((words[0x1402c] >> 5) & 0xffff == TABLE_BYTES and
            (words[0x15d30] >> 5) & 0xffff == ENTRY_BYTES, "table shape")


def comparison_exit(working, reference, index):
    """Model the equal exit for synthetic table snapshots. No disk input or output."""
    require(type(index) is int and 0 <= index < TABLE_BYTES // ENTRY_BYTES, "entry index")
    require(len(working) == len(reference) == TABLE_BYTES, "table length")
    # The reviewed operation preserves every attribute bit except bit 55.
    offset = index * ENTRY_BYTES + 48 + 6
    return (working[:offset] == reference[:offset] and
            (working[offset] & 0x7f) == reference[offset] and
            working[offset+1:] == reference[offset+1:])


def slot_evidence(pe, fastboot, observed, storage):
    from boot_reason import evidence as reason_evidence
    from slot_scan import observed_scan, review_scan
    from slot_update import update_evidence
    from slot_media import media_evidence
    from slot_handoff import handoff_evidence
    from slot_snapshot import evidence as snapshot_evidence
    from slot_fallback import evidence as fallback_evidence
    require(hashlib.sha256(pe).hexdigest() == PE, "wrong slot review input")
    review(pe)
    review_scan(pe)
    require(fastboot["is-userspace"] == "no" and fastboot["product"] == "pineapple"
            and fastboot["slot-count"] == "2" and fastboot["has-slot:boot"] == "yes"
            and fastboot["current-slot"] == observed["slot"] == "b", "wrong slot evidence")
    require(fastboot["slot-unbootable:b"] == "no" and fastboot["slot-successful:b"] == "yes"
            and fastboot["slot-unbootable:a"] == "yes", "changed slot flags")
    return dict(boot_reason=reason_evidence(pe), fallback=fallback_evidence(pe, fastboot),
                snapshot=snapshot_evidence(pe), ufs_media=media_evidence(pe, storage),
                active_scan=observed_scan(fastboot), update=update_evidence(pe, fastboot),
                loader_check=handoff_evidence(pe), ota_abl_sha256=ABL,
                observed_slot="b", observed_unbootable=False,
                compared_bytes=TABLE_BYTES, entry_bytes=ENTRY_BYTES,
                equal_tables_skip_this_update=True, active_flag_alone_proves_equality=False,
                live_table_equality_verified=False, installed_abl_match_verified=False,
                persistent_write_ruled_out=False, temporary_boot_verified=False)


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
    parser.add_argument("--slot-review", action="store_true", help="review only the OTA slot comparison")
    parser.add_argument("ota", type=Path)
    parser.add_argument("images", type=Path, nargs="?")
    args = parser.parse_args()
    if args.slot_review and not args.images:
        result = slot_evidence(firmware(args.ota, record("receipt")), record("fastboot"),
                               record("boot-path"), record("boot-storage"))
    elif args.images and not args.slot_review:
        result = check(args.ota, args.images)
    else:
        parser.error("use OTA IMAGES or --slot-review OTA")
    print(json.dumps(result, indent=2, sort_keys=True))
