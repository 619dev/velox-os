"""Synthetic mode-1 UFS passes for the recorded waffle partition grouping."""
from device import require
from slot_handoff import ACTIVE, active_changes
from slot_status import evidence as status_evidence


def review_media(pe):
    from target.handoff import address, word
    require(pe.startswith(b"UFS\0", address(pe, 0x1406c, 0x14070, 23)), "different storage path")
    # Additional anchors to review_update: saved LUN, per-copy restart,
    # reference store before WriteBlocks and error exit before FlushBlocks.
    checks = {
        0x169d4: 0x52800020, 0x169e4: 0x17fff586,
        0x1405c: 0x2a1f03f5, 0x1407c: 0xb9459268, 0x14080: 0x6b0802bf,
        0x14084: 0x54003622, 0x140e0: 0xaa1703e1, 0x140ec: 0x2a1503e0,
        0x140f0: 0xb4000068, 0x14158: 0xb90067f5, 0x141a8: 0x2a1c03e8,
        0x141ac: 0xaa1f03fc, 0x141c4: 0xb90057e8, 0x141f0: 0xb94596a8,
        0x141f4: 0xeb08039f, 0x141f8: 0x54001182, 0x1421c: 0xaa1703e1,
        0x14224: 0x97ffb8c6, 0x14228: 0xb50000c0, 0x14230: 0xb94067e9,
        0x14234: 0x6b09011f, 0x143bc: 0x3900c308, 0x14404: 0x29402129,
        0x14408: 0x290623a9, 0x14410: 0x9100079c, 0x1441c: 0x17ffff75,
        0x1442c: 0xb94057fc, 0x14544: 0xaa0003f6, 0x14548: 0xb7f80d60,
        0x1455c: 0xb94067f5, 0x145d0: 0xb7f816a0, 0x145e0: 0x110006b5,
        0x145ec: 0x17fffea4, 0x146fc: 0x54000220, 0x14728: 0x540000c0,
        0x14740: 0xf9400be0, 0x14744: 0x97ffc34b, 0x14754: 0x54000d21,
        0x14764: 0xd65f03c0,
    }
    require(all(word(pe, pc) == op for pc, op in checks.items()), "different UFS update loop")


def simulate(luns, working, reference, primary, backup, *, fail=None):
    desired = working.copy()
    for name in active_changes(working, "_b", 2):
        desired[name] ^= ACTIVE
    result, snapshot, copies = update_pass(luns, desired, reference, primary, backup, fail=fail)
    if fail is not None:
        result["same_ram_retry"] = simulate(luns, desired, snapshot, **copies)
    return result


def update_pass(luns, desired, reference, primary, backup, *, fail=None):
    """Aligned populated entries, matching types, other bytes identical.

    Only represented LUNs are reported. A failed service leaves media untouched
    in this counterexample. Successful writes update the simulated copy.
    """
    require(0 < len(luns) <= 256 and all(type(v) is int and 0 <= v < 8 for v in luns.values()),
            "unsupported LUN map")
    for table in (desired, reference, primary, backup):
        require(table.keys() == luns.keys() and
                all(type(v) is int and 0 <= v < 1 << 64 for v in table.values()), "bad attributes")
    snapshot = reference.copy()
    copies = {"primary": primary.copy(), "backup": backup.copy()}
    writes, flushes = [], []

    def result():
        return dict(write_calls=writes, flush_luns=flushes, reference_matches=desired == snapshot,
                    differing_copies=[key for key, table in copies.items() if table != desired])

    if desired != snapshot:
        for lun in sorted(set(luns.values())):
            for key, table in copies.items():
                changed = [n for n in luns if luns[n] == lun and table[n] != desired[n]]
                if not changed:
                    continue
                for name in changed:
                    snapshot[name] = desired[name]
                writes.append([lun, key])
                if fail == (lun, key):
                    return result(), snapshot, copies
                for name in changed:
                    table[name] = desired[name]
            flushes.append(lun)
    require(fail is None, "requested failure site not reached")
    return result(), snapshot, copies


def media_evidence(pe, storage):
    review_media(pe)
    luns = storage["scsi_luns"]
    require(storage["slot"] == "b" and luns == {
        "xbl_a": 1, "xbl_config_a": 1, "xbl_b": 2, "xbl_config_b": 2,
        "boot_a": 4, "boot_b": 4, "abl_a": 4, "abl_b": 4}, "different storage grouping")
    aligned = {name: ACTIVE if name.endswith("_b") else 0 for name in luns}
    aligned.update(boot_a=0xc0 << 48, boot_b=0x47 << 48)
    cases = {}
    for name in luns:
        if name == "boot_b":  # Must remain active for the observed selection.
            continue
        before = aligned.copy()
        before[name] ^= ACTIVE
        cases[name] = simulate(luns, before, before, before, before)["write_calls"]
    before = dict(aligned, abl_a=ACTIVE)
    failures = {key: simulate(luns, before, before, before, before, fail=(4, key))
                for key in ("primary", "backup")}
    return dict(single_active_bit_drift=cases, abl_a_write_error=failures,
                error_propagation=status_evidence(pe),
                firmware_lun_mapping_verified=False, retry_observed=False, live_media_verified=False)
