# SPDX-License-Identifier: AGPL-3.0-only
"""Package the tested generic lab payload using AOSP avbtool. No device access."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from device import require
from layout import aligned, parse
from target.generic_entry import PAGE, SIZE

TOOL = "78a50c8620985709f2e131cf948dcd66ecc43f09ed735e09d75751a7e21e4eb8"
SALT = hashlib.sha256(b"Velox OS OnePlus 12 generic init lab v1").digest()


def extent(data):
    require(len(data) == SIZE, "wrong partition length")
    count = parse("init_boot", data[:PAGE], SIZE)["ramdisk_bytes"]
    end = PAGE + aligned(count)
    require(end <= SIZE-2*PAGE and not any(data[PAGE+count:end]), "bad ramdisk padding")
    return end


def envelope(data):
    end = extent(data)
    magic, major, minor, length, start, size, reserved = struct.unpack_from(">4sIIQQQ28s", data, SIZE-64)
    require((magic, major, minor, length, start, reserved) == (b"AVBf", 1, 0, end, end, bytes(28))
            and 256 <= size <= PAGE and not any(data[start+size:-64]), "wrong footer layout")
    vm = data[start:start+size]
    require(struct.unpack_from(">4sIIQQI", vm) == (b"AVB0", 1, 0, 0, size-256, 0)
            and not any(vm[112:128]), "unexpected signing or rollback fields")
    return vm


def validate(data, lab):
    end = extent(lab)
    require(not any(lab[end:]) and data[:end] == lab[:end], "changed QEMU payload")
    vm = envelope(data)
    require(len(vm) == 576 and struct.unpack_from(">10Q", vm, 32) ==
            (0, 0, 0, 0, 272, 0, 272, 0, 0, 272) and
            vm[128:256] == b"avbtool 1.3.0".ljust(128, b"\0"), "unexpected metadata header")
    row = struct.pack(">QQQ32sIIII60x", 2, 192, end, b"sha256", 9, 32, 32, 0)
    row += b"init_boot" + SALT + hashlib.sha256(SALT+data[:end]).digest()
    prop = struct.pack(">QQQQ", 0, 48, 13, 10) + b"velox.profile\0waffle-lab\0"
    require(vm[256:] == row.ljust(208, b"\0")+prop.ljust(112, b"\0"), "wrong lab descriptors")
    return end


def checked(path, entry):
    data = path.read_bytes()
    require(len(data) == entry["size"] and hashlib.sha256(data).hexdigest() == entry["sha256"],
            "unverified source")
    return data


def build(tool, stock, backup, lab_path, output):
    from rehearse import record
    proof = record("generic-lab")
    lab = checked(lab_path, dict(size=SIZE, sha256=proof["image_sha256"]))
    end = extent(lab)
    require(proof["cases"]["board"] == "board checks complete" and
            proof["ramdisk_bytes"] == struct.unpack_from("<I", lab, 12)[0]
            and not any(lab[end:]), "wrong lab source")
    return _build(tool, stock, backup, lab, output)


def _build(tool, stock, backup, lab, output):
    from boot_backup import private_file, read_manifest
    from slot_metadata import metadata
    from rehearse import record
    end = extent(lab)
    ota = checked(stock, record("receipt")["partitions"]["init_boot"])
    manifest = read_manifest(backup)["images"]
    for name in ("init_boot", "vbmeta"):
        require(private_file(backup/(name+".img")) == manifest[name]["size"], "invalid backup")
    modified = checked(backup/"init_boot.img", manifest["init_boot"])
    root = checked(backup/"vbmeta.img", manifest["vbmeta"])
    length, salt, expected = metadata(root)[4]["init_boot"]
    require(length == extent(ota) and hashlib.sha256(salt+ota[:length]).digest() == expected,
            "unexpected parent descriptor")
    require(envelope(ota) == envelope(modified) and extent(modified) > length and
            hashlib.sha256(salt+modified[:length]).digest() != expected,
            "unexpected modified image")
    for source in (modified, lab):
        require(source[:12]+source[16:PAGE] == ota[:12]+ota[16:PAGE], "different v4 header")
    script = tool.read_bytes()
    require(hashlib.sha256(script).hexdigest() == TOOL, "unexpected avbtool release")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder/"avbtool.py").write_bytes(script)
        image = folder/"init_boot.img"

        def run(command, *args, success=True):
            result = subprocess.run([sys.executable, "-I", "avbtool.py", command, "--image", image.name, *args],
                                    cwd=folder, timeout=15, capture_output=True)
            require(result.returncode == (0 if success else 1), "unexpected avbtool result")
            if not success:
                require(b"does not match digest in descriptor" in result.stderr.lower(), "unexpected rejection")

        image.write_bytes(lab[:end])
        run("add_hash_footer", "--partition_name", "init_boot", "--partition_size", str(SIZE),
            "--hash_algorithm", "sha256", "--salt", SALT.hex(), "--prop", "velox.profile:waffle-lab")
        run("verify_image")
        data = image.read_bytes()
        validate(data, lab)
        require(hashlib.sha256(salt+data[:length]).digest() != expected, "unexpected parent match")
        with image.open("r+b") as stream:
            stream.seek(PAGE)
            stream.write(bytes([data[PAGE]^1]))
        run("verify_image", success=False)
    with open(output, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        require(stream.write(data) == SIZE, "incomplete output")
    require(output.read_bytes() == data, "changed output")
    return dict(image_sha256=hashlib.sha256(data).hexdigest(), image_bytes=SIZE, payload_bytes=end,
                payload_matches_generic_lab=True, modified_retains_stock_metadata=True,
                embedded_hash_verified=True, corruption_rejected=True, signed=False,
                matches_parent_descriptor=False, device_boot_verified=False, phone_contacted=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("tool", "stock", "backup", "lab", "output"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.tool, args.stock, args.backup.resolve(), args.lab, args.output), indent=2))
