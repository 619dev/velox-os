"""Conditional direct-flow checks for the pinned PJD110 ABL. Never run the PE."""
import struct

from device import require
from slot_tables import SITES, targets

SETTERS = {0x1675c, 0x16850, 0x24428}
GETTERS = {0x1624c, 0x16554, 0x17954, 0x2440c}


def branch_target(pc, op, width, shift):
    sign = 1 << (width - 1)
    offset = (op >> shift) & (2 * sign - 1)
    return pc + 4 * ((offset ^ sign) - sign)


def walk(pe, root, decisions, *, tables=None, stops=()):
    # End at the ABL UFS interface and stack-check failure (spin at 0x14d0).
    return walk_text(pe, root, decisions, end=0x9a000, tables=tables,
                     stops=set(stops) | {0xd6c4, 0x147c}, nonreturn={0x147c})


def walk_text(pe, root, decisions, *, end, tables=None, stops=(), nonreturn=(), follow_calls=True):
    """Direct branches in a single PE with image-specific text and call boundaries."""
    todo = [root]
    seen, indirect = set(), set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        require(0x1000 <= pc < end and not pc % 4, "outside reviewed text")
        seen.add(pc)
        if pc in stops:
            continue
        op, = struct.unpack_from("<I", pe, pc)
        if op & 0x7c000000 == 0x14000000:  # B, BL
            target = branch_target(pc, op, 26, 0)
            if follow_calls or not op >> 31:
                todo.append(target)
            if not op >> 31 or target in nonreturn:
                continue
        elif op & 0xff000010 == 0x54000000 or op & 0x7e000000 in (0x34000000, 0x36000000):
            width = 14 if op & 0x7e000000 == 0x36000000 else 19
            take = decisions.get(pc)
            if take is not False:
                todo.append(branch_target(pc, op, width, 5))
            if take is True:
                continue
        elif op & 0xfe000000 == 0xd6000000:
            kind = op & 0xfffffc1f
            if kind == 0xd61f0000 and tables and pc in tables:
                todo.extend(tables[pc])
                continue
            if kind != 0xd65f0000:  # RET
                indirect.add(pc)
            if kind != 0xd63f0000:  # BLR
                continue
        todo.append(pc + 4)
    return seen, indirect


def decisions(a, b):
    # Model the recorded B selection only. In this graph 0x17630 supplies
    # zero to the ordinary failure handler. Check the other caller separately.
    require(all(type(v) is int and 0 <= v <= 255 for v in (a, b)), "invalid flag byte")
    alternate_ok = a & 0xc0 == 0x40
    return {0x1739c: bool(b & 128), 0x173a0: not bool(b & 64),
            0x16ab8: not alternate_ok, 0x16e50: False, 0x16e58: alternate_ok}


def review(pe):
    from target.handoff import word
    checks = {
        0x1480: 0x52800028, 0x1484: 0xb9000fe8, 0x14d0: 0xb9400fe8, 0x14d4: 0x35ffffe8,
        # Both failure handlers compare the alternate entry's bits 54 and 55.
        0x33290: 0x94000133, 0x33b74: 0x34000268, 0x33b78: 0x97ff8b9d,
        0x16aa4: 0x9a940114, 0x16aac: 0x97fffc78, 0x16ab4: 0x940007f7,
        0x16ab8: 0x54000f21, 0x16b10: 0x97fffcf1, 0x16c9c: 0xb24107f3,
        0x18a90: 0xb9403408, 0x18a94: 0xd2e00809, 0x18a98: 0xd3607d08,
        0x18a9c: 0x924a0508, 0x18aa0: 0xeb09011f, 0x18aa4: 0xd65f03c0,
        # The ordinary path may mark the current slot before checking its peer.
        0x1739c: 0xb50002b7, 0x173a0: 0xb4000296, 0x1762c: 0x2a1f03e0,
        0x17630: 0x97fffda8, 0x16cec: 0x2a0003f4, 0x16da4: 0x52800020,
        0x16dac: 0x3209014a, 0x16db0: 0x29002909, 0x16db4: 0x97fff492,
        0x16e3c: 0x9a950115, 0x16e44: 0x97fffb92, 0x16e4c: 0x72001e9f,
        0x16e50: 0x540006a1, 0x16e54: 0x9400070f, 0x16e58: 0x54000660,
        0x16f70: 0x97fffbd9, 0x2ffe0: 0x52800020, 0x2ffe4: 0x97ff9b3b,
        # w1=0 selects the setter, w1=1 the getter in review_lun_query.
        0x16758: 0x2a1f03e1, 0x16848: 0x2a1f03e1, 0x24420: 0x2a1f03e1,
        0x24404: 0x52800021, 0x18bc4: 0x52800021,
    }
    require(all(word(pe, pc) == op for pc, op in checks.items()), "different fallback conditions")
    # Enumerate direct calls/tail branches over this PE's reviewed text.
    calls = {0xd6c4: set(), 0x18bc4: set(), 0x16cd0: set(), 0x15ed4: set()}
    for pc in range(0x1000, 0x9a000, 4):
        op = word(pe, pc)
        if op & 0x7c000000 == 0x14000000:
            target = branch_target(pc, op, 26, 0)
            if target in calls:
                calls[target].add(pc)
    require(calls == {0xd6c4: SETTERS | {0x2440c, 0x18bc8}, 0x18bc4: GETTERS - {0x2440c},
                      0x16cd0: {0x17630, 0x2ffe4}, 0x15ed4: {0x16b10, 0x16f70, 0x21c50}},
            "unexpected direct slot callers")


def evidence(pe, fast):
    review(pe)
    require(fast["current-slot"] == "b" and fast["slot-successful:b"] == "yes"
            and fast["slot-unbootable:b"] == "no" and fast["slot-successful:a"] == "yes"
            and fast["slot-unbootable:a"] == "yes", "different slot observation")
    for offset, name, root in ((0x9a828, b"boot", 0x25afc), (0x9a7c8, b"set_active", 0x21988),
                               (0x9a7a8, b"flash:", 0x23e10)):
        ptr, handler = struct.unpack_from("<QQ", pe, offset)
        require(handler == root and pe.startswith(name + b"\0", ptr), "different command")
    all_paths, _ = walk(pe, 0x25afc, {})
    require(0x2ffe4 not in all_paths and {0x16b10, 0x16f70, 0x16db4} <= all_paths
            and all_paths & SETTERS == {0x1675c, 0x16850}, "different failure paths")
    require(walk(pe, 0x21988, {})[0] & SETTERS == {0x1675c, 0x16850}
            and walk(pe, 0x23e10, {})[0] & SETTERS == {0x24428}, "missing control paths")
    tables = {pc: targets(pe, pc, *spec) for pc, spec in SITES.items()}
    expanded, _ = walk(pe, 0x25afc, {}, tables=tables)
    require(0x2ffe4 not in expanded, "additional failure caller via switch")
    cases, switches = {}, {}
    for name, a, b in (("recorded", 0xc0, 0x40), ("a_eligible", 0x40, 0x40),
                       ("b_unsuccessful", 0xc0, 0)):
        seen, indirect = walk(pe, 0x25afc, decisions(a, b))
        cases[name] = dict(setter_sites=len(seen & SETTERS), unresolved_indirect_sites=len(indirect),
                           mark_current_site=0x16db4 in seen, boot_lun_query=0x17954 in seen,
                           active_update_site=0x169e4 in seen)
        reached, pending = walk(pe, 0x25afc, decisions(a, b), tables=tables)
        sites = reached.intersection(tables)
        switches[name] = dict(table_sites=len(sites),
                              distinct_targets=len(set().union(*(tables[p] for p in sites))),
                              additional_instructions=len(reached - seen),
                              unresolved_indirect_sites=len(pending),
                              setter_sites=len(reached & SETTERS),
                              mark_current_site=0x16db4 in reached,
                              boot_lun_query=0x17954 in reached,
                              active_update_site=0x169e4 in reached)
    return dict(direct_flow=cases, with_switches=switches, assumes_stable_selection=True, indirect_targets_verified=False,
                persistent_write_ruled_out=False, independent_recovery_verified=False)
