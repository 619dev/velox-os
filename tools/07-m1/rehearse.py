"""Rebuild the six recovery inputs in an empty host directory without a phone."""
import argparse
import json
from pathlib import Path
import tempfile

from device import check, require
from extract import extract
from layout import layout
from ota_trust import verify
from rescue import inspect_ramdisk

RECORD = Path(__file__).resolve().parents[2] / "docs/07-m1"


def record(name):
    return json.loads((RECORD / (name + ".json")).read_text())


def compare_inventory(before, after, receipt):
    props = check(after)
    require(before == after, "inventory changed since the hardware entry attempt")
    require(props["ro.boot.slot_suffix"] == receipt["slot"] == "_b"
            and props["ro.build.fingerprint"] == receipt["build"], "wrong slot or build")
    return props


def rehearse(before, after, ota, certs):
    receipt = record("receipt")
    props = compare_inventory(before, after, receipt)
    trust = verify(ota, certs, receipt)
    require(trust == record("ota-trust"), "signature receipt changed")
    with tempfile.TemporaryDirectory() as tmp:
        images = Path(tmp) / "images"
        report = extract(after, ota, images)
        require(report["payload_sha256"] == receipt["payload_sha256"], "different payload")
        require({n: report["partitions"][n] for n in receipt["partitions"]} == receipt["partitions"],
                "target hash or size changed")
        headers = layout(receipt, images)
        require(headers == record("layout"), "different image headers")
        inspect_ramdisk(images / "recovery.img", headers["recovery"]["ramdisk_bytes"],
                        trust["signer_cert_sha256"])
    return dict(build=props["ro.crdroid.display.version"], slot=receipt["slot"],
                inventory_unchanged=True, ota_sha256=trust["zip_sha256"],
                signature_matches_baseline=True, rebuilt_and_verified=sorted(headers),
                packaged_recovery_has_signer=True, physical_restore_tested=False,
                independent_recovery_verified=False, temporary_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after", "ota", "certs"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    print(json.dumps(rehearse(json.loads(args.before.read_text()), json.loads(args.after.read_text()),
                              args.ota, args.certs), indent=2, sort_keys=True))
