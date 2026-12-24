"""Check a whole-file OTA CMS signature against the installed Android OTA certs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import zipfile

from device import require


def footer(stream):
    size = stream.seek(0, 2)
    require(size >= 28, "short ZIP")
    stream.seek(-6, 2)
    start, magic, comment = struct.unpack("<HHH", stream.read(6))
    require(magic == 65535 and 6 < start <= comment <= size - 22, "bad signature footer")
    stream.seek(-22 - comment, 2)
    end = stream.read()
    require(end.startswith(b"PK\x05\x06") and b"PK\x05\x06" not in end[4:]
            and int.from_bytes(end[20:22], "little") == comment, "ambiguous ZIP end")
    return size - comment - 2, end[-start:-6]


def verify(ota, trust, receipt):
    require(ota.is_file() and trust.is_file(), "expected local ZIP files")
    with tempfile.TemporaryDirectory() as temp, ota.open("rb") as stream:
        signed, signature = footer(stream)
        root = Path(temp)
        (root / "signature.der").write_bytes(signature)
        with zipfile.ZipFile(trust) as keys:
            files = [entry for entry in keys.infolist() if not entry.is_dir()]
            require(0 < len(files) <= 64 and all(0 < f.file_size <= 65536 for f in files), "cert bundle")
            certs = [keys.read(f) for f in files]
        require(all(c.startswith(b"-----BEGIN CERTIFICATE-----") for c in certs), "expected PEM")
        (root / "keys.pem").write_bytes(b"\n".join(certs))
        # Only external device certificates may supply the signer. There is no web PKI chain.
        args = ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", "signature.der",
                "-nointern", "-certfile", "keys.pem", "-noverify", "-content", "/dev/stdin",
                "-out", os.devnull, "-signer", "signer.pem"]
        digest = hashlib.sha256()
        stream.seek(0)
        with subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE) as proc:
            while signed:
                block = stream.read(min(signed, 1024**2))
                require(block, "truncated ZIP")
                digest.update(block)
                proc.stdin.write(block)
                signed -= len(block)
            proc.stdin.close()
            require(proc.wait() == 0, "OTA signer or signature mismatch")
        digest.update(stream.read())
        require(digest.hexdigest() == receipt["zip_sha256"], "OTA differs from receipt")
        signer = (root / "signer.pem").read_bytes()
        require(signer.count(b"-----BEGIN CERTIFICATE-----") == 1, "expected one signer")
        der = subprocess.check_output(["openssl", "x509", "-outform", "DER"], input=signer)
        return dict(zip_sha256=digest.hexdigest(), signer_cert_sha256=hashlib.sha256(der).hexdigest(),
                    installed_system_cert_match=True, whole_file_signature_verified=True,
                    installed_recovery_trust_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("ota", "certs", "receipt"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.ota, args.certs, json.loads(args.receipt.read_text())), indent=2))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))
