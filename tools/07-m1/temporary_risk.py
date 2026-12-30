"""Compare cold-entry observations with synthetic OTA slot updates. No USB access."""
from collections import Counter
from itertools import product
import json

from device import require
from firmware_check import TARGETS
from rehearse import record
from slot_media import ACTIVE, simulate
from slot_scan import scan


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
        luns = luns | {"uefi_b": 4}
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
    units = luns | {"uefi_b": 4}
    for a, b in product(compatible_flags(flags, "a"), compatible_flags(flags, "b")):
        if scan(a, b) != "b":
            continue
        table = {n: ACTIVE if n.endswith("_b") else 0 for n in units}
        table.update(boot_a=a << 48, boot_b=b << 48)
        calls = simulate(units, table, table, table, table)["write_calls"]
        examples.setdefault("write" if calls else "no_write",
                            dict(boot_a=a, boot_b=b, write_calls=calls))
    return dict(partitions=sizes, compatible=model, synthetic_examples=examples)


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
    return dict(fastboot_bounds=bounds, cold_queries=cold, earlier_queries=full, cold_with_uefi_b=expanded,
                payload_sha256=image["payload_sha256"], within_download_limit=True,
                installed_abl_match_verified=guard["installed_abl_match_verified"],
                live_attributes_verified=storage["partition_attributes_verified"],
                firmware_boot_lun_verified=storage["firmware_boot_lun_verified"],
                slot_metadata_update_possible=download["slot_metadata_update_possible"],
                persistent_write_ruled_out=guard["persistent_write_ruled_out"],
                bootloader_acceptance_verified=image["bootloader_acceptance_verified"])


if __name__ == "__main__":
    print(json.dumps(review(), indent=2, sort_keys=True))
