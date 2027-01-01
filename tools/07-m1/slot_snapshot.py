"""Offline ABL partition handle replay. None denotes a failed record lookup."""
import struct

from boot_selection import ENTRY_BYTES, TABLE_BYTES, comparison_exit
from device import require
from slot_handoff import ACTIVE
from slot_scan import scan

CAPACITY = TABLE_BYTES // ENTRY_BYTES


def evidence(pe):
    from target.handoff import address, word

    working = address(pe, 0x13c4c, 0x13c50, 0)
    require(working == address(pe, 0x18a6c, 0x18a70, 9) == address(pe, 0x14024, 0x14028, 0)
            and ENTRY_BYTES == 132 and CAPACITY == 256 and TABLE_BYTES == 0x8400,
            "unexpected enumeration layout")
    checks = {
        # Zero the working array and reset the count.
        0x13c48: (0x52908001,),
        0x13c58: (0x2a1f03e2,),
        0x13c6c: (0xb90597bf, 0xf940b508, 0xd63f0100),
        # Per-unit handle list, global index, unit and table bounds.
        0x13c8c: (0x5283010a,),
        0x13ca8: (0xb9459129, 0xeb09029f, 0x54000a82, 0x92407d16),
        0x13cc0: (0x9400136b, 0x9b0a2288, 0x5280108a, 0xaa1f03fa),
        0x13cd4: (0x9baa26db, 0x52830009, 0x8b090117),
        0x13ce0: (0xb94002e9, 0x8b1a02c8, 0xeb09035f),
        0x13cec: (0x54000802, 0xf103fd1f, 0x540007c8),
        # Count before testing status. Only success copies a record.
        0x13d00: (0xf9400260, 0xaa1503e1, 0xf9404d08, 0xd63f0100),
        0x13d10: (0xb94597a8, 0x11000508, 0xb90597a8, 0xb7f80360),
        0x13d20: (0xf9400388, 0xaa1b03e0, 0xf9400be1),
        0x13d2c: (0x52801002, 0x94001309),
        0x13d3c: (0x540004e0,),
        0x13d90: (0x54000240,),
        0x13dbc: (0x540000e0,),
        # Both paths tag the unit and advance. Snapshot and compare full arrays.
        0x13dd8: (0xb9008374, 0x9100075a, 0x91006273, 0x9102137b),
        0x13de8: (0x17ffffbe, 0xf94007f3, 0x5283010a),
        0x13df4: (0x91000694, 0x8b0a0273, 0x17ffffaa),
        0x13e0c: (0x52908002,),
        0x13e18: (0x940012cf,),
        0x1402c: (0x52908002,),
        0x14048: (0x940012e1, 0xb40037e0),
    }
    require(all(word(pe, pc + 4*i) == op for pc, ops in checks.items()
                for i, op in enumerate(ops)), "different partition enumeration")
    return dict(handle_capacity=CAPACITY, failed_lookup_consumes_entry=True,
                record_bytes=128, lun_offset=128, snapshot_bytes=TABLE_BYTES,
                runtime_handle_count_verified=False)


def snapshot(units):
    """Each list represents one LUN in enumeration order, including empty units."""
    work = bytearray(TABLE_BYTES)
    count = 0
    for lun, handles in enumerate(units):
        for record in handles:
            if count == CAPACITY:
                break
            offset = count * ENTRY_BYTES
            if record is not None:
                require(type(record) is bytes and len(record) == 128, "wrong record length")
                work[offset:offset+128] = record
            struct.pack_into("<I", work, offset+128, lun)
            count += 1
    return work, bytes(work), count


def synthetic_record(name, flags):
    encoded = name.encode("utf-16le")
    require(0 < len(encoded) < 72 and "\0" not in name, "invalid synthetic name")
    return struct.pack("<48xQ72s", flags << 48, encoded)


def replay_b(units):
    """Check the equal exits only. Assume successful UFS and boot/abl type checks."""
    work, reference, count = snapshot(units)
    require(count == sum(map(len, units)), "truncated handle list")
    names = {}
    for index in range(count):
        offset = index * ENTRY_BYTES
        name = work[offset+56:offset+128].decode("utf-16le").split("\0", 1)[0]
        if name:
            require(name not in names, "ambiguous partition")
            names[name] = index
    require({"boot_a", "boot_b", "abl_b"} <= names.keys(), "incomplete boot selection")
    a, b = names["boot_a"], names["boot_b"]
    require(scan(work[a*ENTRY_BYTES+54], work[b*ENTRY_BYTES+54]) == "b", "expected B")
    require(work[b*ENTRY_BYTES+54] & 64, "retry path outside replay")
    first = comparison_exit(work, reference, b)
    if not first:
        return dict(handles=count, clear_equal=False, active_equal=None)
    # A failed lookup has zero name length and already-clear bit 50.
    for name, index in names.items():
        pos = index * ENTRY_BYTES + 48
        flags, = struct.unpack_from("<Q", work, pos)
        flags = flags | ACTIVE if name.endswith("_b") else flags & ~ACTIVE
        struct.pack_into("<Q", work, pos, flags)
    return dict(handles=count, clear_equal=True, active_equal=work == reference)


def synthetic_rows(units, attrs, locations):
    """Use only measured counts and sampled flags. Remaining names are placeholders."""
    rows = [[] for _ in units]
    for name, lun in locations.items():
        rows[lun].append(synthetic_record(name, attrs[name]))
    for lun, row in enumerate(rows):
        unit = units[str(lun)]
        other = unit["populated"] - len(row)
        changes = unit["modeled_active_changes"] - len(unit.get("known_changes", []))
        require(0 <= changes <= other, "inconsistent placeholder count")
        row.extend(synthetic_record(f"other{lun}_{i}", 4 if i < changes else 0)
                   for i in range(other))
    return rows


def scenarios(units, attrs, locations):
    rows = synthetic_rows(units, attrs, locations)
    base = replay_b(rows)
    return dict(one_handle_per_partition=base,
                extra_failed_lookup_per_unit=replay_b([[None] + row for row in rows]),
                additional_handles_before_truncation_in_base=CAPACITY - base["handles"],
                actual_enumeration_verified=False)
