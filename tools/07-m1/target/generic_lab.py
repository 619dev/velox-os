# SPDX-License-Identifier: AGPL-3.0-only
"""Guard the private archive path and require Linux unpacking evidence."""
from pathlib import Path

from device import require
from layout import aligned


def receive(stream, kernel, config, length):
    require(any(line.split()[1:3] == ["/tmp", "tmpfs"] and "noexec" in line.split()[3].split(",")
                for line in Path("/proc/mounts").read_text().splitlines()), "missing volatile work area")
    require(b"Velox PID 1 unavailable, refusing fallback" in kernel and
            {'CONFIG_STATIC_USERMODEHELPER=y', 'CONFIG_STATIC_USERMODEHELPER_PATH=""',
             'CONFIG_RD_LZ4=y', 'CONFIG_BLK_DEV_RAM=y', '# CONFIG_INITRAMFS_FORCE is not set'}
            <= set(config.splitlines()), "unexpected init policy")
    block = stream.read(aligned(length)+1)
    require(len(block) == aligned(length) and block[:4] == bytes.fromhex("02214c18")
            and int.from_bytes(block[4:8], "little") == length-8 and not any(block[length:]),
            "bad external block")
    return block


def unpacked(text):
    markers = ("Trying to unpack rootfs image as initramfs...", "Freeing initrd memory:",
               "Run /velox-init as init process")
    require(all(text.count(s) == 1 for s in markers) and text.count(" as init process") == 1
            and text.index(markers[0]) < text.index(markers[1]) < text.index(markers[2]),
            "incomplete unpack sequence")
    require(not any(s in text for s in ("rootfs image is not initramfs", "looks like an initrd",
                                        "Initramfs unpacking failed", "Decoding failed", "/initrd.image",
                                        "Velox PID 1 unavailable", "Failed to execute")),
            "initrd fallback or unpack error")


def expanded_config(config, observed, available):
    """One possible XBC encoding of the measured lengths, never private values."""
    import struct
    require(config.endswith(b"#BOOTCONFIG\n") and
            struct.unpack("<II", config[-20:-12]) == (len(config)-20, sum(config[:-20])),
            "invalid test bootconfig")
    body = config[:-20]
    require((observed["lines"], observed["longest_line_bytes"], observed["rendered_bytes"],
             available, len(body), body.count(b"\n")) == (39, 54, 1477, 1346, 331, 11),
            "different measured geometry")
    # Linux prints two extra spaces and two quotes per single-valued key.
    # Add 28 unknown keys with inert values, with one 54-byte rendered line.
    left = observed["rendered_bytes"] - 4*observed["lines"] - len(body)
    for i in range(28):
        length = 51 if not i else left//(28-i)
        prefix = f"androidboot.vxfixture{i:02d}=".encode()
        require(len(prefix)+1 < length <= 51, "invalid filler line")
        body += prefix.ljust(length-1, b"x") + b"\n"
        left -= length
    lines = body.splitlines()
    require(left == 0 and len(lines) == 39 and max(map(len, lines))+4 == 54
            and len(body)+4*len(lines) == 1477 and available-20-len(body) == 5,
            "wrong formatted size")
    # Trailing spaces are legal XBC whitespace. This is a simulation choice.
    body += b" "*5
    return body + struct.pack("<II", len(body), sum(body)) + b"#BOOTCONFIG\n"
