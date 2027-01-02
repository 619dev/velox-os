# SPDX-License-Identifier: AGPL-3.0-only
"""Reconstruct every destination from the finished ZIP before publishing locally."""
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import struct
import subprocess
import zipfile

import payload
from images import digest, require
from kit import inspect, pairs, selected
from ota_trust import verify as cms
from payload import sha, decode, parts, operations, read_blob
from rom import META, CERT, PROPS, BUILD, metadata


def verify_sig(raw, value, pub, work):
    inner = selected(raw, {1: 2})[1]
    info = selected(inner, {2: 2, 3: 5})
    require(len(info[2]) == 256 and info[3] == struct.pack("<I", 256), "signature length")
    path = work / "check.sig"
    path.write_bytes(info[2])
    subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub,
                    "-pkeyopt", "digest:sha256", "-sigfile", path], input=value, check=True, capture_output=True)


def ranges(z, length):
    info = pairs(z, META)
    ordered = []
    for name in ("payload.bin", PROPS, META, META + ".pb"):
        item = z.getinfo(name)
        require(item.compress_type == zipfile.ZIP_STORED, "compressed stream")
        z.fp.seek(item.header_offset + 26)
        n, extra = struct.unpack("<HH", z.fp.read(4))
        pos = item.header_offset + 30 + n + extra
        ordered.append(f"{name.split('/')[-1]}:{pos}:{item.file_size}")
    require(info["ota-streaming-property-files"] == ",".join(ordered), "stream offsets")
    ordered.insert(0, f"payload_metadata.bin:{ordered[0].split(':')[1]}:{length}")
    require(info["ota-property-files"] == ",".join(ordered), "payload offsets")
    return {k: v for k, v in info.items() if k.endswith("property-files")}


def replay(src, manifest, expected, signed):
    cursor = count = 0
    with ThreadPoolExecutor(4) as pool:
        for name, part in parts(manifest):
            require(not selected(part, {2: 0, 3: 2, 4: 2, 9: 0}), "Android postinstall")
            image = sha()
            pending = deque()
            for op, size in operations(part):
                require(op[2] == cursor, "payload gap")
                blob = read_blob(src, op)
                signed.update(blob)
                cursor += len(blob)
                count += 1
                pending.append(pool.submit(decode, op[1], blob, size))
                if len(pending) >= 6:
                    image.update(pending.popleft().result())
            for job in pending:
                image.update(job.result())
            require(image.hexdigest() == expected[name]["sha256"], "readback " + name)
    return cursor, count


def verify(path, cert, work, original, changed, values, *, defer_slot=False):
    bundle = work / "engineering.zip"
    with zipfile.ZipFile(bundle, "w") as z:
        z.write(cert, "local.pem")
    cms(path, bundle, {"zip_sha256": digest(path)})
    pub = work / "ota.pub"
    pub.write_bytes(subprocess.check_output(["openssl", "x509", "-in", cert, "-pubkey", "-noout"]))
    expected = original.copy()
    for name, image in changed.items():
        expected[name] = dict(size=image.stat().st_size, sha256=digest(image))
    with zipfile.ZipFile(path) as z:
        require(pairs(z,PROPS).get("SWITCH_SLOT_ON_REBOOT")==("0" if defer_slot else None),
                "unexpected slot switch property")
        require(z.read(CERT) == cert.read_bytes(), "wrong certificate")
        found, _ = inspect(z, {"ro.product.device": "OP5929L1", "ro.product.vendor.device": "OP595DL1",
                               "ro.build.fingerprint": BUILD, "ro.build.date.utc": str(values[14]),
                               "ro.build.version.security_patch": values[18].decode(),
                               "ro.build.version.sdk": "36", "ro.build.version.incremental": "0.7-eng.1"})
        require(found == expected, "partition set mismatch")
        with z.open("payload.bin") as src:
            meta, output = payload.header(src)
            require(all(output[k] == values[k] for k in (14, 15, 18)), "firmware metadata")
            offsets = ranges(z, len(meta) + payload.SIG)
            require(metadata(values, offsets) == (z.read(META), z.read(META + ".pb")), "metadata")
            signed = sha(meta)
            verify_sig(src.read(payload.SIG), signed.digest(), pub, work)
            cursor, count = replay(src, meta[24:], expected, signed)
            require(cursor == output[4], "signature offset")
            verify_sig(src.read(payload.SIG), signed.digest(), pub, work)
            require(not src.read(1), "trailing payload")
    return dict(partitions=len(expected), replaced=sorted(changed), operations=count,
                defer_slot_requested=defer_slot, zip_bytes=path.stat().st_size, full_readback=True, local_signatures=True,
                recovery_acceptance_verified=False, desktop_boot_verified=False, installable=False)
