"""Reviewed compiler switch tables in the pinned waffle ABL only."""
from device import require

# BR -> CMP, unsigned guard, ADRP, number of entries. Register lifetimes
# between these sites were reviewed manually for this one PE.
SITES = {
    0x1788: (0x1774, 0x1778, 0x16b0, 24),
    0x5ce4: (0x5ccc, 0x5cd4, 0x5c2c, 35),
    0x5ee4: (0x5ec8, 0x5ecc, 0x5ed0, 24),
    0xcb68: (0xcb34, 0xcb4c, 0xcb54, 6),
    0x12260: (0x12244, 0x12248, 0x1224c, 4),
    0x38dc8: (0x38da8, 0x38dac, 0x38db4, 6),
    0x393a8: (0x39394, 0x39398, 0x39358, 4),
    0x3ac80: (0x3ac60, 0x3ac64, 0x3ac6c, 6),
    0x42760: (0x4273c, 0x42740, 0x42744, 8),
    0x42784: (0x42730, 0x42734, 0x42770, 6),
    0x46288: (0x46274, 0x46278, 0x46244, 6),
    0x463f4: (0x463e0, 0x463e4, 0x463c4, 6),
    0x46b80: (0x46b58, 0x46b60, 0x46b64, 9),
    0x4f2a8: (0x4f28c, 0x4f290, 0x4f294, 14),
    0x503ec: (0x503c8, 0x503cc, 0x503d0, 8),
    0x50410: (0x503bc, 0x503c0, 0x503fc, 6),
    0x511b4: (0x51190, 0x51194, 0x51198, 14),
    0x5eab0: (0x5ea90, 0x5ea94, 0x5ea3c, 31),
    0x5f970: (0x5f958, None, 0x5f950, 4),  # UBFX limits the index to two bits
    0x6bd6c: (0x6bd50, 0x6bd54, 0x6bd58, 8),
    0x6c080: (0x6c068, 0x6c070, 0x6bff4, 8),
}


def check_index(pe, pc, compare, guard, page, count, index):
    from target.handoff import word
    if guard is None:
        require(word(pe, compare) == 0x53010b89 and index == 9 and count == 4,
                "expected UBFX w9, w28, #1, #2")
        return
    cmp_op, cond = word(pe, compare), word(pe, guard)
    source = (cmp_op >> 5) & 31
    require(cmp_op & 0x7fffffff == 0x7100001f | (count-1) << 10 | source << 5,
            "different switch bound")
    if source != index:
        require(word(pe, guard+4) == 0x2a0003e0 | source << 16 | index, "missing index copy")
    # Two paired switches enter their second table on B.LS.
    if pc in (0x42784, 0x50410):
        require(cond == 0x54000009 | ((page-guard)//4) << 5, "different switch entry")
    else:
        require(cond & 0xff00001f == 0x54000008, "missing B.HI")


def ordered_targets(pe, pc, compare, guard, page, count):
    from target.handoff import address, word
    adr, load, add, br = (word(pe, i) for i in range(pc-12, pc+4, 4))
    base, index, entry = (load >> 5) & 31, (load >> 16) & 31, load & 31
    dest = adr & 31
    opcode = load & 0xffe0fc00
    require(opcode in (0x38606800, 0x78607800), "expected indexed LDRB or LDRH")
    width = 1 if opcode == 0x38606800 else 2
    require(adr & 0x9f000000 == 0x10000000 and
            add == 0x8b000800 | entry << 16 | dest << 5 | dest and
            br == 0xd61f0000 | dest << 5, "different relative dispatch")
    check_index(pe, pc, compare, guard, page, count, index)
    table = address(pe, page, page+4, base)
    require(0x8d000 <= table and table + count*width <= min(0x9a000, len(pe)), "bad table range")
    delta = ((adr >> 29) & 3) | ((adr >> 3) & 0x1ffffc)
    origin = pc - 12 + ((delta ^ 0x100000) - 0x100000)
    result = [origin + 4*int.from_bytes(pe[i:i+width], "little")
              for i in range(table, table + count*width, width)]
    require(all(0x1000 <= p < 0x8d000 and not p % 4 for p in result), "bad switch target")
    return result


def targets(pe, pc, compare, guard, page, count):
    return set(ordered_targets(pe, pc, compare, guard, page, count))
