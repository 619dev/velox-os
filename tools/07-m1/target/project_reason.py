"""Read the pinned OplusProject module as data. No device or firmware execution."""
import zlib

from boot_selection import PE, UEFI
from builtin.check import digest
from device import require
from target.handoff import address, word

PROJECT = "c80725e4fde601947328927edeb8445c134d48ca8ff11c39e10eaf394059375c"


def second_volume(raw):
    require(digest(raw) == UEFI, "unreviewed UEFI")
    decoder = zlib.decompressobj(31)
    volume = decoder.decompress(raw[0x1932a0:0x2df57b], 3907593)
    require(decoder.eof and not decoder.unused_data and len(volume) == 3907592,
            "unexpected second firmware volume")
    return volume


def project_image(raw):
    volume = second_volume(raw)
    start, end = 0x14ceac, 0x158eac
    require(volume[start-4:start] == bytes.fromhex("04c00010") and
            volume.startswith("OplusProject\0".encode("utf-16le"), end+4), "wrong PE section")
    image = volume[start:end]
    require(digest(image) == PROJECT, "different OplusProject")
    return image


def reason_byte(shared):
    """Snapshot only. Other clients can update the shared field later."""
    require(type(shared) is bytes and len(shared) == 100, "unexpected project record")
    return shared[56]


def check_protocol(image, abl):
    require(digest(abl) == PE, "different ABL")
    # Project and reset reason interfaces share identifiers across both images.
    pairs = ((address(abl, 0x1a12c, 0x1a14c, 0), address(image, 0x2148, 0x2150, 1)),
             (address(abl, 0xec3c, 0xec4c, 0), address(image, 0x15e8, 0x15f0, 0)))
    for client, server in pairs:
        guid = abl[client:client+16]
        require(len(guid) == 16 and any(guid) and image[server:server+16] == guid,
                "different protocol GUID")
    table = address(image, 0x214c, 0x2154, 2)
    require(table == 0xa6e0 and int.from_bytes(image[table+56:table+64], "little") == 0x1590
            and word(abl, 0x1a384) == 0xf9401d08 and word(abl, 0x1a388) == 0xd63f0100,
            "different Project Protocol getter")
    source = address(image, 0x2040, 0x2044, 1)
    require(source == 0xaa2c and address(image, 0x16b4, 0x16b8, 0) == source+56,
            "reset output outside project field")
    require(image.startswith("EDL\0".encode("utf-16le"), address(image, 0x3a28, 0x3a2c, 19))
            and image.startswith(b"vol_up_pressed:%d,vol_down_pressed:%d", address(image, 0x2b48, 0x2b50, 1)),
            "different volume input handling")
    blocks = {
        # Entry checks inputs before initializing and installing Project Protocol.
        0x1204: (0x940000b3,),
        0x14d0: (0x1400030d,),
        0x2114: (0x94000259, 0x97ffffe4, 0xb4000100),
        0x213c: (0x97fffd57, 0x97ffff9e),
        0x216c: (0xf940a508, 0xd63f0100),
        # Reset reason callback output, copy into SMEM item 0x87 and getter.
        0x15e4: (0xaa0003f4,),
        0x15fc: (0xf940a108, 0xd63f0100, 0xaa0003f3),
        0x1620: (0xf94007e0, 0xaa1403e1, 0xaa1f03e2, 0xaa1f03e3, 0xf9400408, 0xd63f0100),
        0x16bc: (0x97ffffc5,),
        0x2000: (0x528010e0, 0x52800c81, 0x910063a2, 0xf9400508, 0xd63f0100),
        0x202c: (0x52800c93,),
        0x2048: (0xaa1303e2, 0x94000afa),
        0x2054: (0x528010e0, 0x910033e1, 0x910043e2, 0xf9400908, 0xd63f0100, 0xaa0003f3, 0xb4000160),
        0x2098: (0xf9400be8, 0x90000049, 0xf9051128),
        0x1590: (0xb0000048, 0xf9451108, 0xb9403909, 0xaa0003e8, 0xaa1f03e0, 0x39000109, 0xd65f03c0),
        # Two volume samples and conditional call, distinct from the getter.
        0x2b18: (0x910013e1, 0x2a1f03e0, 0x97ffffa5, 0xb7f80340, 0x528000a0, 0x910003e3),
        0x2b30: (0x52800021, 0x52800022, 0x97ffff36, 0xaa0003f3, 0xb7f80340, 0x294057f4),
        0x2b54: (0x2a1503e2, 0x2a1403e3, 0x94000521, 0x710006bf, 0x540002a1, 0x7100069f, 0x54000261, 0x940003aa),
        # Runtime services pointer and platform-specific reset request.
        0x41c8: (0xf9402c28, 0xd0000029, 0xf9056528),
        0x3a24: (0xf0000028,),
        0x3a30: (0xf9456508, 0xf9403500, 0xf9000fa0, 0xaa1303e0, 0x97fffd38, 0xaa1303e3, 0xf9400fa4),
        0x3a4c: (0xf9400bf3, 0xaa0003e2, 0x52800060, 0xaa1f03e1, 0xa8c27bfd, 0xd61f0080),
    }
    for pc, ops in blocks.items():
        require(all(word(image, pc+4*i) == op for i, op in enumerate(ops)),
                "unexpected project code at " + hex(pc))


def review(raw, abl):
    image = project_image(raw)
    check_protocol(image, abl)
    return dict(module_sha256=PROJECT, project_guid_matches=True, reset_guid_matches=True,
                shared_item=0x87, shared_bytes=100, reason_offset=56,
                synthetic_low_byte=reason_byte(bytes(56) + bytes.fromhex("02010000") + bytes(40)),
                volume_check_before_registration=True, conditional_edl_request=True,
                observed_reset_path_verified=False, live_reason_verified=False,
                independent_recovery_verified=False)
