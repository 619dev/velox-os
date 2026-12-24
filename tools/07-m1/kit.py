"""Cross-check an A/B full OTA and six local recovery files without accessing a phone."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import struct
import zipfile

from device import PROFILE, check, lock_report, require


def varint(buf, pos):
    result = 0
    for shift in range(0, 64, 7):
        require(pos < len(buf), "short varint")
        byte = buf[pos]
        pos += 1
        result |= (byte & 127) << shift
        if byte < 128:
            require(result < 2**64, "overflow")
            return result, pos
    raise ValueError("varint overflow")


def fields(buf):
    """Read the subset of protobuf wire types used by update_metadata.proto."""
    pos = 0
    while pos < len(buf):
        key, pos = varint(buf, pos)
        tag, wire = divmod(key, 8)
        require(tag and wire in (0, 1, 2, 5), "invalid field")
        if wire == 0:
            value, pos = varint(buf, pos)
        else:
            if wire == 2:
                size, pos = varint(buf, pos)
            else:
                size = 8 if wire == 1 else 4
            require(pos + size <= len(buf), "truncated field")
            value = buf[pos:pos + size]
            pos += size
        yield tag, wire, value


def selected(buf, schema):
    result = {}
    for tag, wire, value in fields(buf):
        if tag in schema:
            require(tag not in result and schema[tag] == wire, "ambiguous field")
            result[tag] = value
    return result


def targets(manifest):
    found = {}
    minor = None
    for tag, wire, value in fields(manifest):
        if tag == 12:
            require(wire == 0 and minor is None and value == 0, "expected full payload")
            minor = value
        if tag == 16:
            require(wire == 0 and value == 0, "partial update")
        if tag != 13:
            continue
        require(wire == 2, "partition wire type")
        part = selected(value, {1: 2, 6: 2, 7: 2})
        require(6 not in part and 7 in part, "delta or missing target")
        name = part.get(1, b"").decode("ascii")
        require(name and name not in found, "missing or duplicate partition")
        info = selected(part[7], {1: 0, 2: 2})
        require(info.get(1, 0) > 0 and len(info.get(2, b"")) == 32, "partition size/hash")
        found[name] = {"size": info[1], "sha256": info[2].hex()}
    require(set(PROFILE["support"]) <= found.keys(), "missing recovery components")
    return found


def pairs(archive, name):
    require(archive.getinfo(name).file_size <= 65536, "oversized metadata")
    values = {}
    for line in archive.read(name).decode().splitlines():
        key, sep, val = line.partition("=")
        require(sep and key and key not in values, "invalid metadata")
        values[key] = val
    return values


def inspect(archive, props):
    names = archive.namelist()
    require(len(names) == len(set(names)), "duplicate ZIP entry")
    meta = pairs(archive, "META-INF/com/android/metadata")
    require(meta.get("ota-type") == "AB" and "pre-build" not in meta and
            "pre-build-incremental" not in meta, "expected full A/B OTA")
    devices = meta.get("pre-device", "").split(",")
    require(sorted(devices) == sorted([props["ro.product.device"], props["ro.product.vendor.device"]]),
            "mismatch pre-device")
    for field, prop in (("post-build", "ro.build.fingerprint"),
                        ("post-timestamp", "ro.build.date.utc"),
                        ("post-security-patch-level", "ro.build.version.security_patch"),
                        ("post-sdk-level", "ro.build.version.sdk"),
                        ("post-build-incremental", "ro.build.version.incremental")):
        require(meta.get(field) == props[prop], "mismatch " + field)
    values = pairs(archive, "payload_properties.txt")
    size = archive.getinfo("payload.bin").file_size
    require(str(size) == values.get("FILE_SIZE"), "payload size")
    with archive.open("payload.bin") as stream:
        header = stream.read(24)
        require(len(header) == 24, "short payload")
        magic, version, length, signatures = struct.unpack(">4sQQI", header)
        require(magic == b"CrAU" and version == 2 and 0 < length <= 64 << 20 and
                24 + length + signatures < size, "invalid payload header")
        manifest = stream.read(length)
        digest = hashlib.sha256(header + manifest)
        require(str(24 + length) == values.get("METADATA_SIZE") and
                base64.b64encode(digest.digest()).decode() == values.get("METADATA_HASH"),
                "payload metadata mismatch")
        found = targets(manifest)
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
        require(base64.b64encode(digest.digest()).decode() == values.get("FILE_HASH"), "payload hash")
    return found, digest.hexdigest()


def verify(data, ota, folder):
    props = check(data)
    require(ota.is_file(), "expected OTA ZIP")
    with zipfile.ZipFile(ota) as archive:
        found, digest = inspect(archive, props)
    for name in PROFILE["support"]:
        path = folder / (name + ".img")
        require(not path.is_symlink() and path.is_file() and
                path.stat().st_size == found[name]["size"], name + " absent or wrong size")
        with path.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == found[name]["sha256"],
                    name + " digest mismatch")
    return dict(payload_sha256=digest, partitions=found, slot=props["ro.boot.slot_suffix"],
                build=props["ro.build.fingerprint"], offline_match=True,
                android_lock_report=lock_report(props), bootloader_verified=False,
                signature_verified=False, recovery_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("device", "ota", "images"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(json.loads(args.device.read_text()), args.ota, args.images),
                         indent=2, sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))
