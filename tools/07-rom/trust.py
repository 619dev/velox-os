# SPDX-License-Identifier: AGPL-3.0-only
"""Verify the three signed regions against the pinned 12.11 Recovery, offline."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from audit import recovery_certs, public
from images import OUT, digest, record, require
from ota_trust import footer
from payload import CHUNK, SIG, header, sha
from rom import NAME
from verify_rom import verify_sig


def whole(path, pem, work):
    # Recovery's OTA format signs all bytes up to the ZIP comment length.
    with path.open("rb") as stream:
        size, der = footer(stream)
        signature = work / "ota.der"
        signature.write_bytes(der)
        stream.seek(0)
        args = ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", signature,
                "-nointern", "-certfile", pem, "-noverify", "-content", "/dev/stdin",
                "-out", "/dev/null"]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            try:
                with proc.stdin:
                    while size:
                        block = stream.read(min(size, CHUNK))
                        require(block, "short signed content")
                        proc.stdin.write(block)
                        size -= len(block)
            except BrokenPipeError:
                return False
            return proc.wait() == 0


def verify_regions(path, cert):
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        pem, pub = work / "cert.pem", work / "public.pem"
        pem.write_bytes(cert)
        pub.write_bytes(public(cert))
        result = {"whole_zip": whole(path, pem, work)}
        with zipfile.ZipFile(path) as z, z.open("payload.bin") as stream:
            require(z.namelist().count("payload.bin") == 1, "duplicate payload")
            meta, values = header(stream)
            signed = sha(meta)
            for region, size in (("metadata", 0), ("payload", values[4])):
                while size:
                    block = stream.read(min(size, CHUNK))
                    require(block, "short payload")
                    signed.update(block)
                    size -= len(block)
                try:
                    verify_sig(stream.read(SIG), signed.digest(), pub, work)
                    result[region] = True
                except subprocess.CalledProcessError:
                    result[region] = False
            require(not stream.read(1), "trailing data")
        return result


def compare(source, recovery):
    require(digest(source) == record("receipt")["zip_sha256"], "wrong reference ZIP")
    certs = recovery_certs(recovery)
    require(len(certs) == 1, "unexpected trust set")
    stock = verify_regions(source, certs[0])
    require(all(stock.values()), "12.11 positive control failed")
    rom = OUT / NAME
    local = verify_regions(rom, (OUT / "keys/ota.crt").read_bytes())
    require(all(local.values()), "engineering signature failure")
    return dict(stock_with_recovery=stock, engineering_with_local=local,
                engineering_with_recovery=verify_regions(rom, certs[0]),
                phone_contacted=False, install_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("recovery", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.stock, args.recovery), indent=2))
