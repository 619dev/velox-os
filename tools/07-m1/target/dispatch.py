# SPDX-License-Identifier: AGPL-3.0-only
"""Model only the uncompressed ARM64 dispatch on virt, never run firmware."""
import struct

from device import require
from target.handoff import word
from target.image_v4 import arm64

# Reviewed instruction encodings, independent of any input bytes.
MAGIC = (0x528a483b, 0x72ac89bb)  # w27 = 0x644d5241
CHECK = (0xb9403b28, 0x6b1b011f)  # compare Image+56 with w27
LOAD = (0x394543e8, 0xf9405ff4)  # mode byte at sp+336, kernel at sp+184
CALL = (0xf9406be0, 0xaa1f03e1, 0xaa1f03e2, 0xaa1f03e3, 0xd63f0280)
SITES = {
    0x73ec: (0x390543ff,), 0x73fc: MAGIC[:1], 0x7404: MAGIC[1:],
    0x743c: CHECK + (0x54000060, 0x52800028, 0x390543e8),
    0x76b0: (0xa90ba3e9,), 0x76f4: (0xa90ca7e8,),
    0x7a0c: CHECK + (0x54000241, 0xf9406be8, 0xf9405fe9, 0xf9400b2a,
                     0xcb090108, 0xeb08015f, 0x540001c9),
    0x7a5c: (0x52800028, 0x390543e8),
    0x8d70: LOAD + (0x34000568,),  # cbz w8, 0x8e24
    0x8e24: CALL,
}


def review(pe):
    for pc, instructions in SITES.items():
        for i, expected in enumerate(instructions):
            require(word(pe, pc+4*i) == expected, "unexpected ABL dispatch")


def entry(image, kernel, dtb):
    footprint = arm64(image)
    require(0 < kernel < dtb < 1 << 64 and kernel % (2 << 20) == dtb % 8 == 0
            and footprint <= dtb-kernel, "invalid dispatch window")
    # Linux starts at byte zero, not the EFI entry point. Check that the
    # second instruction jumps forward into file-backed executable text.
    require(word(image, 0) == 0xfa405a4d, "unexpected MZ instruction")
    branch = word(image, 4)
    require(branch >> 25 == 0xa, "expected forward B")
    target = 4 + 4*(branch & 0x1ffffff)
    size, offset, flags = struct.unpack_from("<II12xI", image, 64+24+160+16)
    require(flags & 0x20000000 and offset <= target <= offset+size-4, "entry outside text")
    return dict(file_bytes=len(image), runtime_bytes=footprint, branch_offset=target,
                headroom_bytes=dtb-kernel-footprint)


def stub(kernel, dtb):
    # Synthetic stack frame at stub+128. Deliberately seed x1..3 nonzero.
    # Replace unrelated platform services with a local mode check and trap
    # on an alternate mode or unexpected return. No external code is copied.
    code = (0x10000409, 0x9100013f, 0xf9405ff9,  # adr x9,+128; mov sp,x9; ldr x25,[sp,#184]
            0xaa1903e1, 0xaa1903e2, 0xaa1903e3,
            *MAGIC, *CHECK, 0x1a9f07e8, 0x390543e8,  # cset w8,ne; strb
            *LOAD, 0x34000048, 0xd4200000, *CALL, 0xd4200000)
    frame = bytearray(128+352)
    struct.pack_into(f"<{len(code)}I", frame, 0, *code)
    struct.pack_into("<Q", frame, 128+184, kernel)
    struct.pack_into("<Q", frame, 128+208, dtb)
    return bytes(frame)
