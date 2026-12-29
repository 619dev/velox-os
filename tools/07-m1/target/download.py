"""Offline CmdBoot size model for the pinned v4 kernel-only experiment."""
import struct

from boot_selection import application, review
from builtin.check import digest
from layout import aligned, parse
from ram.verify import require

PAGE = 4096


def handler(abl):
    pe = application(abl)
    review(pe)
    # Download count in w19. The v3+ command line is NUL-terminated
    # before the slot handling and load/authentication calls.
    checks = {
        0x25b10: 0x2a0203f3, 0x25b28: 0x71197e7f, 0x25b2c: 0x54000248,
        0x25b7c: 0x2a1303f5, 0x25b80: 0x38428d0a, 0x25ba0: 0x71000d1f,
        0x25ba4: 0x5280c568, 0x25ba8: 0x9a883128, 0x25bac: 0x38286a9f,
        0x25bc4: 0xf9009ff5, 0x25bc8: 0xa912d3e8, 0x25bcc: 0xf90217e9,
        0x25bfc: 0xb4000100, 0x25c1c: 0xf9409fe8, 0x25c20: 0x6b13011f,
        0x25c24: 0x54000089, 0x25c38: 0x51400508, 0x25c40: 0xeb08013f,
        0x25c44: 0x540001a2,
    }
    require(all(struct.unpack_from("<I", pe, pc)[0] == op for pc, op in checks.items()),
            "unexpected CmdBoot path")
    require((checks[0x25b28] >> 10) & 4095 == 1631 and
            (checks[0x25ba4] >> 5) & 65535 == 1579, "unexpected header constants")


def sizes(download, loaded, limit):
    # Only normal v4 lengths are modeled. Reject underflow or truncation
    # rather than simulating wrapped register values.
    require(1632 <= download < 1 << 32 and download <= limit, "invalid download length")
    require(PAGE < loaded <= download, "invalid post-load length")
    require(loaded - PAGE <= limit, "post-load limit exceeded")
    return loaded - PAGE


def check(abl, payload, fast):
    handler(abl)
    require(fast["unlocked"] == "yes" and fast["is-userspace"] == "no", "wrong fastboot record")
    limit = int(fast["max-download-size"], 0)
    info = parse("boot", payload[:PAGE], len(payload))
    require(not info["ramdisk_bytes"] and not any(payload[1580:1584]), "unexpected v4 components")
    require(payload[1579] == 0, "CmdBoot would change the header")
    length = PAGE + aligned(info["kernel_bytes"])
    require(len(payload) == length, "unexpected download padding")
    # The post-load value is unknown. Evaluate only the unchanged-length case.
    compared = sizes(len(payload), length, limit)
    return dict(payload_sha256=digest(payload), download_bytes=length, minimum_header_bytes=1632,
                command_line_nul_offset=1579, header_unchanged=True, recorded_download_limit=limit,
                compared_bytes_if_length_preserved=compared, post_load_length_observed=False,
                bootloader_acceptance_verified=False, slot_metadata_update_possible=True,
                temporary_boot_verified=False)
