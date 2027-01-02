# SPDX-License-Identifier: AGPL-3.0-only
"""Offline developer build. Never invoke adb or fastboot."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import zipfile

import images
from images import OUT, digest, record, require
import payload
from payload import field, targets

META = "META-INF/com/android/metadata"
CERT = "META-INF/com/android/otacert"
PROPS = "payload_properties.txt"
DEVICES = "OP5929L1,OP595DL1"
BUILD = "Velox/waffle/OP5929L1:16/BP4A.251205.006/0.7-eng.1:userdebug/test-keys"
NAME = "VeloxOS-0.7-waffle-ENGINEERING-NOT-FOR-INSTALL.zip"


def metadata(values, offsets):
    timestamp, patch = values[14], values[18].decode()
    info = {"ota-type": "AB", "ota-required-cache": "0", "pre-device": DEVICES,
            "post-build": BUILD, "post-build-incremental": "0.7-eng.1",
            "post-timestamp": str(timestamp), "post-sdk-level": "36",
            "post-security-patch-level": patch, **offsets}
    text = "".join(f"{k}={v}\n" for k, v in sorted(info.items())).encode()
    proto = field(1, 1)
    for k, v in offsets.items():
        proto += field(4, field(1, k) + field(2, v))
    devices = field(1, DEVICES)
    post = devices + field(2, BUILD) + field(3, info["post-build-incremental"])
    post += field(4, timestamp) + field(5, "36") + field(6, patch)
    return text, proto + field(5, devices) + field(6, post)


def directory(z, values, length):
    def entry(name):
        info = z.getinfo(name)
        require(info.file_size < zipfile.ZIP64_LIMIT and not info.extra, "ZIP32 only")
        return f"{name}:{info.header_offset + 30 + len(name)}:{info.file_size}"

    pos = z.fp.tell() + 30 + len(META)
    a = b = b""
    for _ in range(10):
        pb = pos + len(a) + 30 + len(META + ".pb")
        files = ",".join([entry("payload.bin"), entry(PROPS), f"metadata:{pos}:{len(a)}",
                          f"metadata.pb:{pb}:{len(b)}"])
        start = z.getinfo("payload.bin").header_offset + 30 + len("payload.bin")
        pair = metadata(values, {"ota-property-files": f"payload_metadata.bin:{start}:{length}," + files,
                                 "ota-streaming-property-files": files})
        if pair == (a, b):
            z.writestr(META, a)
            z.writestr(META + ".pb", b)
            return
        a, b = pair
    raise ValueError("unstable offsets")


def sign(path, key, cert):
    with path.open("r+b") as f:
        f.seek(-22, 2)
        end = f.read()
        require(end[:4] == b"PK\x05\x06" and end[-2:] == bytes(2), "ZIP end")
        f.truncate(f.tell() - 2)
        f.seek(0)
        der = subprocess.check_output(["openssl", "cms", "-sign", "-binary", "-noattr",
                                       "-md", "sha256", "-signer", cert, "-inkey", key,
                                       "-outform", "DER"], stdin=f)
        prefix = b"signed by SignApk\0"
        size = len(prefix) + len(der) + 6
        f.seek(0, 2)
        f.write(struct.pack("<H", size) + prefix + der + struct.pack("<HHH", len(der)+6, 65535, size))


def build(source, route, tool, work, *, dedicated=False, defer_slot=False, compact=False):
    require(digest(source) == record("receipt")["zip_sha256"], "wrong firmware package")
    avb, key, cert = images.keys()
    output = work / NAME
    with zipfile.ZipFile(source) as base, base.open("payload.bin") as stream:
        meta, values = payload.header(stream)
        original = targets(meta[24:])
        payload.extract_inputs(stream, meta[24:], work)
        changed = images.build(work, route, tool.resolve(), avb, original, dedicated=dedicated)
        with tempfile.TemporaryFile(dir=work) as blobs, zipfile.ZipFile(output, "x") as z:
            updated = payload.rewrite(stream, meta[24:], values, changed, blobs,compact=compact)
            with z.open("payload.bin", "w") as dest:
                props = payload.write(dest, updated, blobs, key)
            if defer_slot:
                props+=b"SWITCH_SLOT_ON_REBOOT=0\n"
            z.writestr(PROPS, props)
            z.writestr(CERT, cert.read_bytes())
            directory(z, values, len(updated) + payload.SIG)
    sign(output, key, cert)
    from verify_rom import verify
    report = verify(output, cert, work, original, changed, values, defer_slot=defer_slot)
    output.replace(OUT / NAME)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "route", "avbtool"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--dedicated-recovery", action="store_true")
    parser.add_argument("--defer-slot", action="store_true",
                        help="Ask update_engine to leave the new slot inactive (virtual staging test)")
    parser.add_argument("--compact-codecs",action="store_true",
                        help="Recompress BZip2 operations for the virtual compact installer")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=OUT) as folder:
        build(args.source, args.route, args.avbtool, Path(folder), dedicated=args.dedicated_recovery, defer_slot=args.defer_slot, compact=args.compact_codecs)
