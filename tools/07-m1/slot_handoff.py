"""Model the later bootable-slot check on synthetic entries, never on a device."""
from collections import Counter
from itertools import product

from device import require
from slot_scan import scan

ACTIVE = 1 << 50


def review_handoff(pe):
    from target.handoff import address, word
    anchors = {
        # Android loader and CmdBoot both pass a boot multi-slot flag
        # to the same function. These sites do not establish runtime reachability.
        0xe694: 0x940013cf, 0xe698: 0x2a0003f4, 0xea6c: 0x910123e0,
        0xea80: 0x390123f4, 0xea94: 0x94008fac,
        # CmdBoot passes the multi-slot byte at offset zero to the loader.
        0x25bd8: 0x390003e0, 0x25bf8: 0x94000aaf, 0x286b4: 0x910003e0,
        0x286c4: 0x140028a0, 0x3296c: 0xaa0003f3, 0x32cb0: 0x39400268,
        0x32cb4: 0x340002e8, 0x32cc4: 0x97ff912d, 0x32cc8: 0xb40005a0,
        # Rescan and check bits 55 and 54 before consulting the retry count.
        0x171a4: 0x97fff138, 0x171a8: 0xb40004c0, 0x17244: 0x97fffa92,
        0x17250: 0xb9403419, 0x172ec: 0xd3575f37, 0x172f0: 0xd3565b36,
        0x1739c: 0xb50002b7, 0x173a0: 0xb4000296, 0x173ac: 0x54000580,
        0x173ec: 0x1400001c, 0x173f8: 0xd3535736, 0x178f8: 0x97fff1c1,
        # UFS maps to 1, not the type-2 shortcut. Compare the first 16 bytes
        # of the selected boot and abl records before checking the boot LUN.
        0xc90c: 0x9400060d, 0xc910: 0xb40005c0, 0xc9c8: 0x52800033,
        0x1745c: 0x97ffd502, 0x17460: 0x7100081f, 0x17464: 0x540000a1,
        0x1749c: 0x52800f0a, 0x174b0: 0x97fff9f7, 0x174cc: 0x785fe116,
        0x174e8: 0x781fe116, 0x174ec: 0x97fff259, 0x17500: 0x52800202,
        0x17510: 0x940005af, 0x17514: 0xb40012c0, 0x17540: 0xb4002080,
        0x17954: 0x9400049c, 0x18bc4: 0x52800021, 0x18bc8: 0x17ffd2bf,
        0x17958: 0xb40002e0, 0x179b8: 0x7100051f, 0x179d0: 0xb4000380,
        0x179d8: 0x7100091f, 0x179f0: 0xb4000280, 0x17a48: 0x54ffd100,
        0x17a88: 0x17fffe78, 0x17468: 0xaa1303e0, 0x1746c: 0x97fffd31,
        # Name suffix match sets bit 50, other names clear it. Mode 1 follows.
        0x16964: 0x54000322, 0x1697c: 0x540000c3, 0x1698c: 0x94000879,
        0x16990: 0xb4000140, 0x16998: 0x29ff2909, 0x169a0: 0x924df94a,
        0x169a8: 0x29002909, 0x169b0: 0x91021294, 0x169c0: 0x320e014a,
        0x169c4: 0x17fffff9, 0x169d4: 0x52800020, 0x169e4: 0x17fff586,
    }
    require(all(word(pe, pc) == op for pc, op in anchors.items()), "different slot handoff")
    require(address(pe, 0x16950, 0x16954, 20) == address(pe, 0x14024, 0x14028, 0) + 56,
            "different name cursor")
    for pc, reg, literal in ((0xc904, 1, b"UFS\0"), (0x17534, 1, b"UFS\0"),
                             (0x17478, 8, "abl_x\0".encode("utf-16le")),
                             (0x179c0, 1, "_a\0".encode("utf-16le")),
                             (0x179e0, 1, "_b\0".encode("utf-16le"))):
        require(pe.startswith(literal, address(pe, pc, pc+4, reg)), "unexpected storage or slot literal")


def review_lun_query(pe):
    from target.handoff import address, word
    # FindBootableSlot clears its output word before calling the getter.
    # Distinguish protocol lookup/version errors from a callback error.
    checks = {
        0x17484: 0xb9000fff, 0x17950: 0x910033e0, 0x17954: 0x9400049c,
        0x18bc4: 0x52800021, 0x18bc8: 0x17ffd2bf, 0xd6dc: 0x2a0103f5,
        0xd6e0: 0xaa0003f3, 0xd700: 0xd28001d6, 0xd704: 0xf2f00016,
        0xd748: 0xb4000280, 0xd79c: 0x52800049, 0xd7a0: 0x72a00029,
        0xd7a8: 0xeb09011f, 0xd7ac: 0x54000408, 0xd800: 0xaa1603f4,
        0xd82c: 0x12001ea8, 0xd830: 0x7100051f, 0xd834: 0x540002e1,
        0xd838: 0xf9400808, 0xd83c: 0xaa1303e1, 0xd840: 0xd63f0100,
        0xd844: 0xb5000540, 0xd890: 0xf9400c08, 0xd894: 0xb9400261,
        0xd898: 0xd63f0100, 0xd8ec: 0xaa1f03f4, 0xd8f0: 0x17ffffc5,
        0xd814: 0xaa1403e0, 0xd828: 0xd65f03c0, 0x17958: 0xb40002e0,
        0x179b4: 0xb9400fe8, 0x179bc: 0x540000e1, 0x179dc: 0x540000c1,
        0x179fc: 0x54fff260, 0x17a3c: 0x17ffff83, 0x17848: 0xb2410ff4,
    }
    require(all(word(pe, pc) == op for pc, op in checks.items()), "different UFS query path")
    for pc, text in ((0xd884, b"Get BootLun =%u\n"), (0xd8dc, b"SetBootLun =%u\n")):
        require(pe.startswith(text + b"\0", address(pe, pc, pc+4, 1)), "different UFS operation")


def lun_case(slot, revision, callback_ok, output):
    """Protocol found. None means the callback left the zeroed output untouched."""
    require(slot in ("a", "b") and type(revision) is int and 0 <= revision < 1 << 64
            and type(callback_ok) is bool and (output is None or
            (type(output) is int and 0 <= output < 1 << 32)), "invalid query case")
    called = revision > 0x10002
    value = output if called and output is not None else 0
    matches = value == {"a": 1, "b": 2}[slot]
    # A match after a failed callback is not reliable evidence of the selected LUN.
    return dict(getter_called=called, wrapper_returns_zero=called, slot_matches=matches,
                confirmed_by_callback=matches and callback_ok)


def query_evidence(pe):
    review_lun_query(pe)
    return dict(operation="get", minimum_revision=0x10003, simulated_b={
        "older_protocol": lun_case("b", 0x10002, False, None),
        "success": lun_case("b", 0x10003, True, 2),
        "wrong_unit": lun_case("b", 0x10003, True, 1),
        "error_untouched": lun_case("b", 0x10003, False, None),
        "error_with_matching_output": lun_case("b", 0x10003, False, 2),
    }, installed_protocol_verified=False, callback_observed=False)


def active_changes(entries, suffix, boot_lun):
    """Assume successful lookup, distinct boot/abl types and UFS query."""
    require(suffix in ("_a", "_b") and type(boot_lun) is int and
            boot_lun == {"_a": 1, "_b": 2}[suffix], "unconfirmed UFS boot LUN")
    require(0 < len(entries) <= 256, "invalid entry count")
    changed = []
    for name, attributes in entries.items():
        require(type(name) is str and name.isascii() and name.isprintable() and 0 < len(name) <= 36
                and type(attributes) is int and 0 <= attributes < 1 << 64, "unsupported entry")
        if bool(attributes & ACTIVE) != name.endswith(suffix):
            changed.append(name)
    return changed


def handoff_evidence(pe):
    review_handoff(pe)
    # Same byte constraints as update_evidence. Assume all other entries
    # already have the requested active bit and the selected slot stays B.
    cases = Counter()
    for a, b in product(range(192, 256), range(64, 128)):
        if scan(a, b) == "b":
            delta = active_changes({"boot_a": a << 48, "boot_b": b << 48}, "_b", 2)
            require(delta in ([], ["boot_a"]), "unexpected active flag difference")
            cases["clear_boot_a" if delta else "unchanged"] += 1
    return dict(shared_loader_rva="0x32944", ufs_query=query_evidence(pe), ufs_required_lun={"a": 1, "b": 2}, active_flag_bit=50,
                successful_slot_skips_retry_decrement=True, synthetic_boot_pairs=dict(cases),
                other_entries_assumed_aligned=True, actual_boot_lun_verified=False,
                live_active_bits_verified=False, persistent_write_ruled_out=False)
