# SPDX-License-Identifier: AGPL-3.0-only
"""Check both OTA signers against the certificate archive recovered from the final OTA."""
import argparse
import io
import json
import struct
from pathlib import Path
import zipfile

import payload
from images import OUT, digest, record, require, word
from layout import aligned
from target.placement import bounds
from recovery_config import certificate, check_bundle, recovery_certs
from recovery_image import CERTS, NAME as RECOVERY, contents, ramdisk
from rom import NAME
from trust import verify_regions
from slot_metadata import metadata


def read_partition(package, name, size):
    with zipfile.ZipFile(package) as z, z.open("payload.bin") as stream:
        meta, _ = payload.header(stream)
        manifest = meta[24:]
        target = payload.targets(manifest)[name]
        require(target["size"] == size, "partition size")
        image = bytearray()
        for op, length in payload.operations(dict(payload.parts(manifest))[name]):
            stream.seek(len(meta) + payload.SIG + op[2])
            image.extend(payload.decode(op[1], payload.read_blob(stream, op), length))
        require(len(image) == size and payload.sha(image).hexdigest() == target["sha256"],
                "partition readback failed")
        return bytes(image)


def recovery_key(image):
    magic, major, minor, original, start, length = struct.unpack_from(">4sIIQQQ", image, len(image)-64)
    require((magic, major, minor) == (b"AVBf", 1, 0) and
            0 < original <= start <= len(image)-64-length and 256 <= length <= 65536, "footer")
    key, rollback, flags, nested, hashes = metadata(image[start:start+length])
    require(rollback == 1780272000 and not flags and not nested and set(hashes) == {"recovery"},
            "unexpected Recovery child")
    size, salt, expected = hashes["recovery"]
    require(size == original and payload.sha(salt + image[:size]).digest() == expected, "AVB hash")
    return key


def placement(recovery, generic):
    # Recorded 12.11 boot-argument and FDT sizes are model inputs, not live addresses.
    model = record("recovery-placement")
    total = model["vendor_bytes"] + word(recovery, 12) + aligned(word(generic, 12))
    margins = {}
    for name in ("dynamic", "fallback"):
        old = model[name]
        offset = old["kernel_offset"]
        footprint = old["dtb_offset"] - offset - old["kernel_headroom_bytes"]
        plan = bounds(offset, old["window_bytes"], footprint, total,
                      model["config_bytes"], model["model_fdt_bytes"])
        margins[name] = {key: value for key, value in plan.items() if "headroom" in key}
    return margins


def verify(stock, original):
    require(digest(stock) == record("receipt")["zip_sha256"], "different stock package")
    reference, = recovery_certs(original)
    local = (OUT / "keys/ota.crt").read_bytes()
    package = OUT / NAME
    recovery = read_partition(package, "recovery", 100 << 20)
    require(payload.sha(recovery).hexdigest() == digest(OUT / RECOVERY), "wrong paired Recovery")
    stock_chain = metadata(read_partition(stock, "vbmeta", 12288))[3]
    new_chain = metadata(read_partition(package, "vbmeta", 12288))[3]
    require(stock_chain["recovery"] == recovery_key(original.read_bytes()) and
            new_chain["recovery"] == recovery_key(recovery), "unpaired Recovery")
    raw = dict(contents(ramdisk(recovery)))[CERTS]
    check_bundle(io.BytesIO(raw), [reference, local])
    with zipfile.ZipFile(io.BytesIO(raw)) as bundle:
        certs = {certificate(bundle.read(f)): bundle.read(f) for f in bundle.infolist()}
    results = {}
    for label, path, expected in (("stock", stock, reference), ("velox", package, local)):
        results[label] = verify_regions(path, certs[certificate(expected)])
        require(all(results[label].values()), "signature mismatch " + label)
    margins = placement(recovery, read_partition(package, "init_boot", 8 << 20))
    return dict(modeled_margins=margins, physical_placement_verified=False,
                stock_parent_matches_velox_recovery=stock_chain["recovery"] == new_chain["recovery"],
                velox_parent_matches_velox_recovery=True,
                offline_signatures=results, recovery_readback=True, verified_signers=len(certs),
                recovery_menu_verified=False, device_boot_verified=False, sideload_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("original", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.stock, args.original), indent=2))
