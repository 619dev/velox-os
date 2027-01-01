"""Check paths before CmdBoot clears B in the exact local OTA. No device I/O."""
import argparse
import json
from pathlib import Path
import struct

from boot_selection import application, review
from device import require
from rehearse import record
from slot_fallback import walk
from slot_scan import review_scan, scan
from slot_snapshot import evidence as enumeration
from slot_tables import SITES, targets
from target.handoff import word
from temporary_risk import measured_state

# Stop before normal image loading, CmdBoot image loading and the clear helper.
# Also stop at entry to the common table updater, retaining the incoming site.
STOPS = {0xea94, 0x25bf8, 0x1710c, 0x13ffc}


def cases(a, b):
    require(scan(a, b) == "b" and a & 0x40, "different selection or A success flag")
    # Independently test a nonempty suffix, A's active/success mask, and
    # the remaining unbootable/priority check with the first mask relaxed.
    require(a & 0x83, "different A fallback flags")
    return {"unconstrained": {}, "suffix_present": {0x137c0: True},
            "a_success": {0x137e8: True}, "a_unbootable_or_priority": {0x137f4: True}}


def trace(pe, root, choices, tables, anchors):
    seen, indirect = walk(pe, root, choices, tables=tables, stops=STOPS)
    require(anchors <= seen, "missing prefix landmarks")
    require(0x13c20 not in seen, "unexpected re-enumeration")
    return dict(scan=0x13684 in seen, initialize_a_store=0x13844 in seen,
                initialize_a_update=0x13a6c in seen, updater=0x13ffc in seen,
                unresolved_indirect_sites=len(indirect))


def evidence(image):
    pe = application(image)
    review(pe)
    review_scan(pe)
    enumeration(pe)
    checks = {0xe688: 0x94001566, 0xe6ec: 0x940019c9, 0x14e18: 0x94000e88,
              0xea94: 0x94008fac, 0x26abc: 0x97ffb2ae, 0x137dc: 0xaa178108,
              0x137b8: 0x12001c08, 0x137bc: 0x7100051f, 0x1391c: 0x14000057}
    require(all(word(pe, pc) == op for pc, op in checks.items()), "different prefix")
    installed = record("installed-firmware")
    measured_state(installed, record("ufs-snapshot"),
                   record("recovery-entry") | record("firmware-vars")["variables"])
    attrs = installed["gpt"]["attribute_bytes"]
    controls = cases(attrs["boot_a"], attrs["boot_b"])
    tables = {pc: targets(pe, pc, *spec) for pc, spec in SITES.items()}
    roots = {"after_snapshot": 0xe68c}
    for key, offset in (("getvar", 633048), ("download", 633064), ("boot", 632872)):
        roots[key], = struct.unpack_from("<Q", pe, offset + 8)
    anchors = {"after_snapshot": {0xe6ec, 0x274e0, 0xea94}, "getvar": {0x26abc},
               "download": set(), "boot": {0x170f8, 0x1710c, 0x25bf8}}
    results = {}
    for key, root in roots.items():
        paths = {}
        for label, choices in controls.items():
            path = trace(pe, root, choices, tables, anchors[key])
            expected = key != "download" and not choices
            require(path["scan"] == (key != "download") and
                    path["initialize_a_store"] == path["initialize_a_update"] ==
                    path["updater"] == expected, "unexpected update path: " + key)
            paths[label] = path
        results[key] = paths
    # Positive controls ensure the cuts did not remove unrelated update paths.
    for root in (0x23e10, 0x21988):
        seen, _ = walk(pe, root, controls["suffix_present"], tables=tables, stops=STOPS)
        require(0x13ffc in seen, "missing update control")
    return dict(paths=results, runtime_tables_verified=False, indirect_targets_verified=False,
                persistent_write_ruled_out=False, native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("abl", type=Path)
    print(json.dumps(evidence(parser.parse_args().abl.read_bytes()), indent=2, sort_keys=True))
