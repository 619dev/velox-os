"""Replay both mode-1 calls with shared RAM and media. No device access."""
import json

from device import require
from firmware_check import TARGETS
from rehearse import record
from slot_handoff import ACTIVE, active_changes
from slot_media import update_pass
from slot_scan import scan
from slot_snapshot import synthetic_rows
from temporary_risk import measured_state


def sequence(luns, baseline, working, *, clear_fail=None, active_fail=None):
    """Start both copies and reference at baseline. Assume execution continues."""
    require({"boot_a", "boot_b", "abl_b"} <= working.keys(), "missing boot entries")
    a, b = ((working["boot_" + slot] >> 48) & 255 for slot in "ab")
    require(scan(a, b) == "b" and b & 64, "outside successful B path")
    desired = working.copy()
    desired["boot_b"] &= ~(1 << 55)
    first, reference, copies = update_pass(luns, desired, baseline, baseline, baseline,
                                           fail=clear_fail)
    for name in active_changes(desired, "_b", 2):
        desired[name] ^= ACTIVE
    second, reference, copies = update_pass(luns, desired, reference, **copies, fail=active_fail)
    return dict(clear=first, active=second, copies_equal=copies["primary"] == copies["backup"],
                changed_copies=[key for key, table in copies.items() if table != baseline])


def review():
    installed, ufs = record("installed-firmware"), record("ufs-snapshot")
    state = measured_state(installed, ufs, record("recovery-entry") | record("firmware-vars")["variables"])
    require(state["modeled_active_changes"] == 0, "recheck baseline")
    gpt = installed["gpt"]
    rows = synthetic_rows(gpt["units"] | ufs["extra_units"], gpt["attribute_bytes"],
                          record("boot-storage")["scsi_luns"] | {"uefi_b": TARGETS["uefi_b"][0]})
    luns, baseline = {}, {}
    for lun, row in enumerate(rows):
        for entry in row:
            name = entry[56:].decode("utf-16le").rstrip("\0")
            luns[name] = lun
            baseline[name] = int.from_bytes(entry[48:56], "little")
    require(len(luns) == state["checked_entries"], "ambiguous names")
    unchanged = sequence(luns, baseline, baseline)
    require(not unchanged["clear"]["write_calls"] and not unchanged["active"]["write_calls"],
            "baseline writes")
    counts = {}
    for name, lun in luns.items():
        if name in ("boot_a", "boot_b"):
            continue  # Changing either active bit alters selection on this phone.
        working = baseline | {name: baseline[name] ^ ACTIVE}
        result = sequence(luns, baseline, working)
        expected = [[lun, "primary"], [lun, "backup"]]
        require(result["clear"]["write_calls"] == result["active"]["write_calls"] == expected
                and not result["changed_copies"], "unexpected transient writes")
        for key in ("primary", "backup"):
            early = sequence(luns, baseline, working, clear_fail=(lun, key))
            late = sequence(luns, baseline, working, active_fail=(lun, key))
            require(not early["changed_copies"] and
                    late["changed_copies"] == (["primary", "backup"] if key == "primary" else ["backup"]),
                    "unexpected interrupted update")
        counts[str(lun)] = counts.get(str(lun), 0) + 1
    # Counterfactual only. Successful B normally skips the decrement.
    retry = baseline["boot_b"] >> 51 & 7
    require(retry > 0, "no retry left")
    lower = baseline | {"boot_b": baseline["boot_b"] - (1 << 51)}
    return dict(retry_counter_control=sequence(luns, baseline, lower),
                baseline=unchanged, single_active_bit_cases_by_lun=counts,
                successful_round_trips=sum(counts.values()), injected_write_errors=4 * sum(counts.values()),
                example_abl_a={key: sequence(luns, baseline, baseline | {"abl_a": baseline["abl_a"] ^ ACTIVE},
                                             active_fail=(4, key)) for key in ("primary", "backup")},
                actual_ram_drift_observed=False, persistent_write_ruled_out=False)


if __name__ == "__main__":
    print(json.dumps(review(), indent=2, sort_keys=True))
