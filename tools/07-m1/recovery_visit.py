"""Summarize local inventory comparisons without attributing them to independent rescue."""
import hashlib
import json
from pathlib import Path
import sys

from device import check, require
from early_args import EXPECTED
from rehearse import record


def compare(before, recovery, after):
    props = check(before)
    check(after)
    require(before == after and props["ro.boot.slot_suffix"] == "_b", "inventory changed")
    require(props["ro.build.fingerprint"] == record("receipt")["build"] and
            before["kernel"] == record("usb")["kernel"], "wrong Android baseline")
    require(recovery["mode"] == "recovery" and recovery["properties"] == EXPECTED,
            "wrong recovery identity")
    require(set(recovery["recovery_bootconfig"]) == set(EXPECTED), "incomplete check")
    if not recovery["bootconfig_readable"]:
        require(set(recovery["recovery_bootconfig"].values()) == {"unknown"}, "unreadable config")
    if not recovery["pstore_directory_searchable"]:
        require(recovery["previous_console_signature"] == "unknown", "unreadable console")
    fingerprint = hashlib.sha256(json.dumps(before, sort_keys=True).encode()).hexdigest()
    return dict(android_inventory_sha256=fingerprint, inventory_unchanged=True,
                slot="b", kernel=before["kernel"], crdroid=props["ro.crdroid.display.version"],
                recovery=recovery, independent_recovery_verified=False,
                user_data_restore_tested=False, temporary_boot_attempted=False)


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    result = compare(*(json.loads((folder / (name + ".json")).read_text())
                       for name in ("before", "recovery-final", "after")))
    print(json.dumps(result, sort_keys=True, indent=2))
