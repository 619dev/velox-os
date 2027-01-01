# SPDX-License-Identifier: AGPL-3.0-only
"""Build a separate engineering Recovery with pinned prebuilt 12.11 programs."""
import argparse
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zipfile

from images import OUT, TOOL, digest, keys, require, word
from audit import recovery_certs
from modified_init import decode, entries
from controller.ramdisk_scope import entries as contents
from recovery_config import certificate, check_bundle
from rom import BUILD

CERTS = b"system/etc/security/otacerts.zip"
NAME = "recovery.ENGINEERING-NOT-FOR-INSTALL.img"


def bundle(stock, local):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, cert in (("crdroid-12-11", stock), ("velox-engineering", local)):
            archive.writestr(zipfile.ZipInfo(name + ".x509.pem"), certificate(cert))
    check_bundle(out, [stock, local])
    return out.getvalue()


def assemble(raw, certs):
    original = entries(raw)
    pos = 0
    while raw[pos:pos+6] == b"070701":
        size = int(raw[pos+54:pos+62], 16)
        length = int(raw[pos+94:pos+102], 16)
        name = raw[pos+110:pos+110+length-1]
        start = (pos+110+length+3) & ~3
        end = (start+size+3) & ~3
        if name == CERTS:
            require(original[name][0] == 0o100644, "certificate file mode")
            updated = (raw[:pos+54] + b"%08x" % len(certs) + raw[pos+62:start] +
                       certs + bytes(-len(certs) % 4) + raw[end:])
            updated += bytes(-len(updated) % 512)
            result = entries(updated)
            require(set(original) == set(result) and
                    [n for n in result if original[n] != result[n]] == [CERTS] and
                    dict(contents(updated))[CERTS] == certs, "unexpected ramdisk change")
            return updated
        pos = end
    raise ValueError("missing certificate archive")


def ramdisk(image):
    size = word(image, 12)
    require(image[:8] == b"ANDROID!" and word(image, 40) == 4 and
            0 < size < len(image)-4096, "unexpected Recovery header")
    return decode(image[4096:4096+size], limit=64 << 20)[1]


def build(source, tool):
    require(digest(tool) == TOOL, "wrong avbtool")
    stock, = recovery_certs(source)
    key, _, cert = keys()
    local = cert.read_bytes()
    original = source.read_bytes()
    raw = assemble(ramdisk(original), bundle(stock, local))
    compressed = subprocess.check_output(["lz4", "-l", "-c"], input=raw)
    head = original[:12] + struct.pack("<I", len(compressed)) + original[16:4096]
    body = head + compressed + bytes(-len(compressed) % 4096)
    offset = struct.unpack_from(">Q", original, len(original)-44)[0]
    require(original[offset:offset+4] == b"AVB0", "missing stock footer")
    rollback = struct.unpack_from(">Q", original, offset+112)[0]
    require(rollback == 1780272000, "unreviewed rollback index")
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        image = Path(tmp) / "recovery.img"
        image.write_bytes(body)
        avb = [sys.executable, "-I", tool.resolve()]
        subprocess.run(avb + ["add_hash_footer", "--image", image, "--partition_name", "recovery",
                              "--partition_size", str(len(original)), "--algorithm", "SHA256_RSA4096",
                              "--hash_algorithm", "sha256", "--rollback_index", str(rollback),
                              "--prop", "com.android.build.recovery.fingerprint:" + BUILD,
                              "--key", key], check=True)
        subprocess.run(avb + ["verify_image", "--image", image, "--key", key], check=True)
        final = image.read_bytes()
        require(len(final) == len(original) and final.startswith(body) and ramdisk(final) == raw,
                "Recovery partition mismatch")
        check_bundle(io.BytesIO(dict(contents(ramdisk(final)))[CERTS]), [stock, local])
        image.replace(OUT / NAME)
    print("Verified independent Recovery image, original programs, two certificates and AVB")


def paired_image(stock_path, destination, program, report):
    """Only admit a Recovery matching the exact certificate and updater pins of PID 1."""
    from target.route_candidate import EXTRA
    stock_cert, = recovery_certs(stock_path)
    local = (OUT / "keys/ota.crt").read_bytes()
    original = stock_path.read_bytes()
    expected = assemble(ramdisk(original), bundle(stock_cert, local))
    image = (OUT / NAME).read_bytes()
    require(image[:12] == original[:12] and image[16:4096] == original[16:4096], "changed header")
    offset = struct.unpack_from(">Q", image, len(image)-44)[0]
    require(image[offset:offset+4] == b"AVB0" and
            struct.unpack_from(">QII", image, offset+112) == (1780272000, 0, 0), "AVB policy")
    raw = ramdisk(image)
    require(raw == expected and len(image) == stock_path.stat().st_size, "different Recovery build")
    require(report.get("recovery_pins") == 12 and report.get("ota_target_slot") == "a" and
            all(report["recovery_checks"].get(k) == "rejected" for k in ("certificates", "updater")),
            "missing dedicated Recovery tests")
    files = entries(raw)
    for name in EXTRA:
        require(b"/" + name + b"\0" in program and files[name][2] in program, "missing Recovery pin")
    destination.write_bytes(image)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("tool", type=Path)
    args = parser.parse_args()
    build(args.source, args.tool)
