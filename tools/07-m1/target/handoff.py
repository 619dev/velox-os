"""Static UEFI-to-ABL variable contract for the pinned waffle OTA only."""
import struct
import zlib

from boot_selection import UEFI, application
from builtin.check import digest
from ram.verify import require

BDS = "35a0556cc642fb1dc3d42d05039e0acae295acd5665788ea53a628845bff86a3"


def first_volume(raw):
    require(digest(raw) == UEFI, "unreviewed UEFI")
    # First guided FV in this specific partition. Bound expansion to its
    # reviewed size and reject truncated or concatenated gzip members.
    decoder = zlib.decompressobj(31)
    fv = decoder.decompress(raw[0x52148:0x193269], 3903497)
    require(decoder.eof and not decoder.unused_data and len(fv) == 3903496, "bad UEFI volume")
    return fv


def qcom_bds(raw):
    fv = first_volume(raw)
    start = 0x3556d4
    end = start + 0x1d000
    require(fv[start-4:start] == bytes.fromhex("04d00110") and
            fv[end+4:end+20] == "QcomBds\0".encode("utf-16le"), "wrong PE section")
    pe = fv[start:end]
    require(digest(pe) == BDS, "unreviewed QcomBds")
    return pe


def word(pe, pc):
    require(0 <= pc <= len(pe)-4, "instruction outside PE")
    return struct.unpack_from("<I", pe, pc)[0]


def address(pe, page_pc, add_pc, reg):
    # Resolve ADRP + ADD (unshifted, same register) using PE-relative RVAs.
    page, add = word(pe, page_pc), word(pe, add_pc)
    require(page & 0x9f00001f == 0x90000000 | reg and
            add & 0xffc003ff == 0x91000000 | reg << 5 | reg, "unexpected address pair")
    delta = ((page >> 29) & 3) | ((page >> 3) & 0x1ffffc)
    if delta & 0x100000:
        delta -= 0x200000
    result = (page_pc & ~4095) + (delta << 12) + ((add >> 10) & 4095)
    require(0 <= result < len(pe), "reference outside PE")
    return result


def contract(bds, abl):
    # QcomBds looks up Kernel. Only the zero-status branch reaches both
    # SetVariable calls. The ABL pair uses the same vendor namespace.
    require(bds.startswith(b"Kernel\0", address(bds, 0x6744, 0x674c, 0)) and
            word(bds, 0x6758) == 0xb40001e0, "unexpected region lookup")
    vendor = address(bds, 0x6798, 0x67a0, 19)
    reader = address(abl, 0x7458, 0xa26c, 25)
    guid = bds[vendor:vendor+16]
    require(len(guid) == 16 and any(guid) and guid == abl[reader:reader+16], "vendor GUID mismatch")
    for name, page_pc, add_pc, reader_pc in (("KernelBaseAddr", 0x679c, 0x67a8, 0x745c),
                                             ("KernelSize", 0x67c4, 0x67cc, 0x747c)):
        encoded = (name + "\0").encode("utf-16le")
        require(bds.startswith(encoded, address(bds, page_pc, add_pc, 0)) and
                abl.startswith(encoded, address(abl, reader_pc, reader_pc+4, 0)), "variable mismatch")
    # Region+32, Region+40, two 8-byte writes via runtime services slot 88.
    for pc, expected in ((0x67a4, 0x910082a4), (0x67c8, 0x9100a2a4),
                         (0x67b8, 0x52800103), (0x67d8, 0x52800103),
                         (0x67b4, 0xf9402d08), (0x67dc, 0xf9402d08)):
        require(word(bds, pc) == expected, "unexpected variable writer")
    # GetVariable slot 72. The combined status must be zero for the
    # dynamic branch. This does not verify firmware service return values.
    for pc, expected in ((0x7454, 0x5280011a), (0xa268, 0xf9402508), (0xa2cc, 0xf9402508),
                         (0x7490, 0xaa000368), (0x7494, 0xb40004e8)):
        require(word(abl, pc) == expected, "unexpected variable reader")
    return dict(region="Kernel", variables=["KernelBaseAddr", "KernelSize"],
                variable_bytes=8, vendor_guid_matches=True, both_reads_required=True,
                installed_firmware_verified=False, variable_values_observed=False)


def review(uefi, abl):
    return dict(contract(qcom_bds(uefi), application(abl)), uefi_sha256=UEFI, qcom_bds_sha256=BDS)
