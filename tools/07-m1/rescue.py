"""Offline checks for a witnessed Recovery menu visit. Does not control USB."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import zipfile

from device import check, require
from layout import layout

CERTS = "system/etc/security/otacerts.zip"
COMPONENTS = ("system/bin/recovery", "system/bin/minadbd", "system/bin/adbd",
              "system/bin/fastbootd", "system/bin/update_engine_sideload",
              "system/etc/recovery.fstab", CERTS)


def check_entry(before, after, entry):
    props = check(before)
    check(after)
    require(before == after, "Android inventory changed")
    require(props["ro.board.platform"] == entry["product"] == "pineapple", "wrong platform")
    require(entry["current-slot"] == "b" and props["ro.boot.slot_suffix"] == "_b", "wrong slot")
    require(entry["is-userspace"] == "no" and entry["unlocked"] == "yes", "wrong boot mode")
    require(entry["snapshot-update-status"] == "none", "snapshot status unsafe or unknown")
    require(entry["slot-successful:b"] == "yes" and entry["slot-unbootable:b"] == "no",
            "B slot not healthy")
    return props


def inspect_ramdisk(path, length, signer):
    with path.open("rb") as src:
        src.seek(4096)
        raw = subprocess.check_output(["lz4", "-dc"], input=src.read(length))
    names = subprocess.check_output(["cpio", "-it"], input=raw, stderr=subprocess.PIPE).decode().splitlines()
    require(all(names.count(name) == 1 for name in COMPONENTS), "unexpected Recovery contents")
    bundle = subprocess.check_output(["bsdtar", "-xOf", "-", CERTS], input=raw, stderr=subprocess.PIPE)
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        for cert in archive.infolist():
            if cert.is_dir():
                continue
            require(cert.file_size < 65536, "large certificate")
            der = subprocess.check_output(["openssl", "x509", "-outform", "DER"], input=archive.read(cert))
            if hashlib.sha256(der).hexdigest() == signer:
                return list(COMPONENTS)
    raise ValueError("no matching Recovery certificate")


def assess(before, after, entry, receipt, trust, images, menu, data):
    props = check_entry(before, after, entry)
    require(receipt["offline_match"] is True and receipt["slot"] == "_b" and
            receipt["build"] == props["ro.build.fingerprint"], "wrong OTA")
    require(trust["zip_sha256"] == receipt["zip_sha256"] and
            trust["installed_system_cert_match"] is True and
            trust["whole_file_signature_verified"] is True, "unverified package")
    info = layout(receipt, images)
    components = inspect_ramdisk(images / "recovery.img", info["recovery"]["ramdisk_bytes"],
                                 trust["signer_cert_sha256"])
    size = receipt["partitions"]["boot"]["size"]
    return dict(crdroid=props["ro.crdroid.display.version"], slot="b", inventory_unchanged=True,
                menu_witnessed_by_owner=menu, owner_data_check=data,
                slot_a_marked_unbootable=entry["slot-unbootable:a"] == "yes",
                recovery_image_components=components, packaged_recovery_has_signer=True,
                recovery_has_own_kernel=bool(info["recovery"]["kernel_bytes"]),
                boot_contains_ramdisk=bool(info["boot"]["ramdisk_bytes"]),
                boot_fits_download_limit=size <= int(entry["max-download-size"], 0),
                supports_boot_variable=entry["supports-boot"], temporary_boot_attempted=False,
                temporary_boot_verified=False, backup_restore_verified=False,
                independent_recovery_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("run", "receipt", "images"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--menu-witnessed", action="store_true")
    parser.add_argument("--owner-data-check", choices=("normal", "unknown", "issue"), default="unknown")
    args = parser.parse_args()
    try:
        result = assess(*(json.loads((args.run / (name + ".json")).read_text())
                          for name in ("before", "after", "entry")),
                        json.loads(args.receipt.read_text()), json.loads((args.run / "trust.json").read_text()),
                        args.images, args.menu_witnessed, args.owner_data_check)
    except (OSError, KeyError, ValueError, TypeError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
