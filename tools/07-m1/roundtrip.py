"""Compare captured Android and bootloader evidence offline. No USB commands."""
import argparse
import hashlib
import json
from pathlib import Path

from device import check, lock_report, require

SIZED = ("boot", "init_boot", "vendor_boot", "recovery")


def compare(before, after, variables, receipt):
    props = check(before)
    check(after)
    require(before == after, "Android inventory changed")
    require(receipt["offline_match"] is True and receipt["build"] == props["ro.build.fingerprint"]
            and receipt["slot"] == props["ro.boot.slot_suffix"], "wrong OTA receipt")
    slot = props["ro.boot.slot_suffix"][1:]
    require(variables["is-userspace"] == "no", "expected bootloader fastboot")
    require(variables["product"] == props["ro.board.platform"] == "pineapple", "platform mismatch")
    require(variables["current-slot"] == slot and variables["slot-count"] == "2", "slot mismatch")
    require(variables["slot-successful:" + slot] == "yes" and
            variables["slot-unbootable:" + slot] == "no", "active slot not confirmed healthy")
    require(variables["unlocked"] in ("yes", "no"), "unknown lock state")
    unlocked = variables["unlocked"] == "yes"
    android = lock_report(props)
    sizes = {}
    for part in SIZED:
        size = int(variables["partition-size:" + part + "_" + slot], 0)
        require(size == receipt["partitions"][part]["size"] > 0, part + " size mismatch")
        sizes[part] = size
    blocked = [s for s in "ab" if variables["slot-unbootable:" + s] == "yes"]
    digest = hashlib.sha256(json.dumps(before, sort_keys=True).encode()).hexdigest()
    return dict(android_inventory_sha256=digest, android_lock_report=android,
                android_disagrees=None if android == "unresolved" else
                unlocked == (android == "android-reports-locked"),
                bootloader_unlocked=unlocked, slot=slot, marked_unbootable=blocked,
                active_partition_bytes=sizes, crdroid=props["ro.crdroid.display.version"],
                inventory_unchanged=True, temporary_boot_verified=False,
                independent_recovery_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("before", "after", "variables", "receipt"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    try:
        result = compare(*(json.loads(path.read_text()) for path in
                           (args.before, args.after, args.variables, args.receipt)))
    except (OSError, KeyError, ValueError, TypeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
