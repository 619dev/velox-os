# SPDX-License-Identifier: AGPL-3.0-only
"""Compare the engineering signer with the pinned 12.11 Recovery and check group capacity."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import zipfile

from images import OUT, digest, entries, record, require, word
from modified_init import decode
from payload import fields, selected, header, targets
from rom import NAME, CERT


def group_size(raw, partitions):
    data = selected(raw, {1: 2, 2: 0})
    group = selected(data[1], {1: 2, 2: 0})
    names = [v.decode() for tag, _, v in fields(data[1]) if tag == 3]
    require(data[2] == 1 and group[1] == b"qti_dynamic_partitions" and
            sorted(names) == ["odm", "product", "system", "system_dlkm", "system_ext",
                              "vendor", "vendor_dlkm"], "unexpected dynamic partition group")
    used = sum(partitions[n]["size"] for n in names)
    require(used <= group[2], "group overflow")
    return dict(group_limit_bytes=group[2], group_image_bytes=used, snapshots_declared=True)


def public(cert):
    return subprocess.check_output(["openssl", "x509", "-noout", "-pubkey"], input=cert)


def recovery_certs(recovery):
    require(digest(recovery) == record("receipt")["partitions"]["recovery"]["sha256"], "recovery")
    data = recovery.read_bytes()
    raw = decode(data[4096:4096 + word(data, 12)], limit=64 << 20)[1]
    bundle = dict(entries(raw))[b"system/etc/security/otacerts.zip"]
    with zipfile.ZipFile(io.BytesIO(bundle)) as certs:
        trusted = [certs.read(i) for i in certs.infolist() if not i.is_dir()]
    require(trusted, "no Recovery signer")
    return trusted


def audit(recovery):
    trusted = [public(c) for c in recovery_certs(recovery)]
    with zipfile.ZipFile(OUT / NAME) as z:
        local = (OUT / "keys/ota.crt").read_bytes()
        require(z.read(CERT) == local, "other signer")
        with z.open("payload.bin") as stream:
            meta, values = header(stream)
        return dict(**group_size(values[15], targets(meta[24:])), recovery_keys=len(trusted),
                    engineering_key_in_recovery=public(local) in trusted, device_space_verified=False,
                    recovery_install_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recovery", type=Path)
    print(json.dumps(audit(parser.parse_args().recovery), indent=2))
