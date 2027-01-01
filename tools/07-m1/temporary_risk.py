"""Compare cold-entry observations with synthetic OTA slot updates. No USB access."""
from collections import Counter
from itertools import product
import json

from device import require
from firmware_check import TARGETS
from rehearse import record
from slot_media import ACTIVE, simulate
from slot_scan import scan
from slot_snapshot import scenarios


def compatible_flags(entry, slot):
    """Only constrain bits actually queried in this session."""
    values = range(256)
    for name, bit in (("successful", 64), ("unbootable", 128)):
        field = f"slot-{name}:{slot}"
        if field not in entry:
            continue
        value = entry[field]
        require(value in ("yes", "no"), "invalid slot flag")
        values = [v for v in values if bool(v & bit) == (value == "yes")]
    field = "slot-retry-count:" + slot
    if field in entry:
        retry = entry[field]
        require(type(retry) is int and 0 <= retry <= 7, "invalid retry count")
        values = [v for v in values if ((v >> 3) & 7) == retry]
    return values


def exposure(entry, luns, *, include_uefi=False):
    require(entry["current-slot"] == "b" and entry["slot-successful:b"] == "yes"
            and entry["slot-unbootable:b"] == "no" and entry["slot-unbootable:a"] == "yes",
            "different cold entry")
    require(luns == {"xbl_a": 1, "xbl_config_a": 1, "xbl_b": 2, "xbl_config_b": 2,
                     "boot_a": 4, "boot_b": 4, "abl_a": 4, "abl_b": 4}, "different storage groups")
    if include_uefi:
        # Model only the additional B link actually observed in Android.
        luns = luns | {"uefi_b": TARGETS["uefi_b"][0]}
    # Fresh reference and matching media. Only the active bits can change
    # in simulate(), so one representative per active pattern suffices.
    patterns = Counter()
    examples = {}
    for a, b in product(compatible_flags(entry, "a"), compatible_flags(entry, "b")):
        if scan(a, b) == "b":
            key = (a & 4, b & 4)
            patterns[key] += 1
            examples[key] = (a, b)
    others = sorted(set(luns) - {"boot_a", "boot_b"})
    outcomes = Counter()
    for key, count in patterns.items():
        a, b = examples[key]
        for bits in product((0, ACTIVE), repeat=len(others)):
            table = dict(zip(others, bits), boot_a=a << 48, boot_b=b << 48)
            writes = simulate(luns, table, table, table, table)["write_calls"]
            units = sorted({lun for lun, _ in writes})
            outcomes[",".join(map(str, units)) or "none"] += count
    return dict(boot_pairs=sum(patterns.values()), other_active_patterns=2**len(others),
                synthetic_cases=sum(outcomes.values()), write_lun_sets=dict(outcomes))


def observed_bounds(report, baseline, luns):
    require(report["slot"] == baseline["current-slot"] == "b" and report["query_rounds"] == 2
            and report["firmware_contents_verified"] is False, "different observation scope")
    variables = report["variables"]
    sizes = {}
    for name, (_, length, _) in TARGETS.items():
        size = variables["partition-size:" + name]
        require(type(size) is int and size >= length and size % 512 == 0, "bad capacity")
        sizes[name] = dict(capacity_bytes=size, ota_bytes=length, extra_bytes=size-length)
    fields = ("slot-successful:a", "slot-retry-count:a", "slot-retry-count:b")
    flags = baseline | {k: variables[k] for k in fields}
    model = exposure(flags, luns, include_uefi=True)
    # Hold all other active bits aligned. Show two states indistinguishable
    # by the recorded getvars, with different effects on the modeled GPT.
    examples = {}
    units = luns | {"uefi_b": TARGETS["uefi_b"][0]}
    for a, b in product(compatible_flags(flags, "a"), compatible_flags(flags, "b")):
        if scan(a, b) != "b":
            continue
        table = {n: ACTIVE if n.endswith("_b") else 0 for n in units}
        table.update(boot_a=a << 48, boot_b=b << 48)
        calls = simulate(units, table, table, table, table)["write_calls"]
        examples.setdefault("write" if calls else "no_write",
                            dict(boot_a=a, boot_b=b, write_calls=calls))
    return dict(partitions=sizes, compatible=model, synthetic_examples=examples)


def measured_state(installed, ufs, flags):
    """Cross-check two Android snapshots. Neither observes ABL's runtime tables."""
    gpt = installed["gpt"]
    require(installed["slot"] == gpt["modeled_slot"] == "b"
            and set(installed["ota_extent_match"]) == set(TARGETS)
            and all(v is True for v in installed["ota_extent_match"].values()), "unmatched firmware")
    require(ufs["boot_lun_enabled"] == gpt["assumes_boot_lun"] == 2
            and ufs["unit_boot_lun_ids"] == {"0": 0, "1": 1, "2": 2, "3": 0, "4": 0, "5": 0},
            "inconsistent UFS selection")
    require(set(gpt["units"]) == {"1", "2", "4"} and set(ufs["extra_units"]) == {"0", "3", "5"},
            "incomplete unit coverage")
    units = gpt["units"] | ufs["extra_units"]
    total = changes = 0
    for unit in units.values():
        count, delta = unit["populated"], unit["modeled_active_changes"]
        require(unit["crc_valid"] is True and unit["copies_equal"] is True
                and type(count) is int and 0 < count <= 256
                and type(delta) is int and 0 <= delta <= count, "invalid GPT evidence")
        total += count
        changes += delta
    require(total <= 256, "outside reviewed table capacity")
    attrs = gpt["attribute_bytes"]
    require(set(attrs) == set(record("boot-storage")["scsi_luns"]) | {"uefi_b"}
            and all(type(v) is int and 0 <= v <= 255 for v in attrs.values()), "invalid sample")
    require(scan(attrs["boot_a"], attrs["boot_b"]) == "b" and
            all(attrs["boot_"+s] in compatible_flags(flags, s) for s in "ab"),
            "different Fastboot observations")
    drift = {k for k, v in attrs.items() if bool(v & 4) != k.endswith("_b")}
    for lun, unit in gpt["units"].items():
        require(len(unit["known_changes"]) <= unit["modeled_active_changes"], "invalid change count")
    require(drift == {n for unit in gpt["units"].values() for n in unit["known_changes"]},
            "inconsistent active flags")
    locations = record("boot-storage")["scsi_luns"] | {"uefi_b": TARGETS["uefi_b"][0]}
    return dict(snapshot_replay=scenarios(units, attrs, locations),
                android_boot_lun=2, checked_units=len(units), checked_entries=total,
                selected_slot="b", modeled_active_changes=changes,
                clear_unbootable_changes_b=bool(attrs["boot_b"] & 128),
                successful_b_skips_retry_decrement=bool(attrs["boot_b"] & 64),
                runtime_snapshot_equality_verified=False, actual_write_observed=False)


def review():
    entry, earlier = record("recovery-entry"), record("fastboot")
    storage, guard = record("boot-storage"), record("slot-guard")
    image, download = record("image-v4"), record("download")
    require(entry["is-userspace"] == "no" and "slot-successful:a" not in entry
            and earlier["slot-successful:a"] == "yes", "review query coverage again")
    require(storage["slot"] == guard["observed_slot"] == "b", "different slot")
    require(image["payload_sha256"] == download["payload_sha256"]
            and image["payload_bytes"] == download["download_bytes"]
            and image["payload_bytes"] <= int(entry["max-download-size"], 0)
            == download["recorded_download_limit"], "different payload or download limit")
    cold = exposure(entry, storage["scsi_luns"])
    full = exposure(earlier, storage["scsi_luns"])
    require(full["boot_pairs"] == guard["active_scan"]["matching_current_slot"],
            "different slot model")
    firmware = record("firmware-check")
    require(firmware["slot"] == "b" and
            {k: v["scsi_lun"] for k, v in firmware["partitions"].items()} ==
            {"abl_b": 4, "uefi_b": 4, "xbl_config_b": 2}, "different firmware links")
    expanded = exposure(entry, storage["scsi_luns"], include_uefi=True)
    bounds = observed_bounds(record("firmware-vars"), entry, storage["scsi_luns"])
    installed = record("installed-firmware")
    measured = measured_state(installed, record("ufs-snapshot"), entry | record("firmware-vars")["variables"])
    vendor = record("vendor-io")
    require(vendor["partition"] == "oplusreserve1" and vendor["requested_blocks"] == 1
            and vendor["write_helper_before_argument_copy"] is True
            and vendor["media_call_reachable"]["one_match"] is True
            and all(vendor["read_result"][key]["write_helper_reachable"] is True
                    for key in ("success", "nonzero"))
            and vendor["persistent_write_ruled_out"] is guard["persistent_write_ruled_out"] is False,
            "review vendor I/O before any temporary boot")
    paired = vendor["paired_io"]
    require(paired["write_status_returned"] is False and paired["runtime_io_verified"] is False
            and all(paired["synthetic_matching_prefix"][str(size)]["no_read_then_write"] == 2
                    for size in (512, 4096)), "review paired vendor lookup failures")
    rescue = record("recovery-access")
    label = rescue["packaged_labels"]["oplusreserve1"]
    matrix = rescue["unconditional_block_allows"]
    require(not matrix["shell"][label] and not matrix["fastbootd"][label]
            and rescue["ota"]["vendor_partition_target"] is False
            and rescue["device_restore_verified"] is False, "review Recovery coverage")
    return dict(vendor_device_restore_verified=False, ota_vendor_partition_target=False,
                vendor_partition_write_possible=True, vendor_write_without_read_callback_possible=True,
                vendor_write_status_returned=paired["write_status_returned"],
                measured_state=measured, fastboot_bounds=bounds, cold_queries=cold,
                earlier_queries=full, cold_with_uefi_b=expanded,
                payload_sha256=image["payload_sha256"], within_download_limit=True,
                installed_abl_match_verified=installed["ota_extent_match"]["abl_b"],
                live_attributes_verified=True,
                firmware_boot_lun_verified=storage["firmware_boot_lun_verified"],
                slot_metadata_update_possible=download["slot_metadata_update_possible"],
                persistent_write_ruled_out=guard["persistent_write_ruled_out"],
                bootloader_acceptance_verified=image["bootloader_acceptance_verified"])


if __name__ == "__main__":
    print(json.dumps(review(), indent=2, sort_keys=True))
