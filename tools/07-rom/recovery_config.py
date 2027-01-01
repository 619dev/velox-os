# SPDX-License-Identifier: AGPL-3.0-only
"""Stage public inputs for a separate Recovery build and test its planned signer set."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

from audit import public, recovery_certs
from images import OUT, ROOT, digest, record, require
from rom import NAME
from trust import verify_regions


def certificate(data):
    # Re-encode only the public X.509 object. Never copy arbitrary PEM contents.
    return subprocess.check_output(["openssl", "x509", "-outform", "PEM"], input=data)


def keyset(certs):
    keys = [public(cert) for cert in certs]
    require(len(keys) == len(set(keys)) == 2, "need two distinct signers")
    return set(keys)


def check_bundle(bundle, expected):
    with zipfile.ZipFile(bundle) as z:
        files = [f for f in z.infolist() if not f.is_dir()]
        require(len(files) == 2 and len({f.filename for f in files}) == 2 and
                all(0 < f.file_size <= 65536 for f in files), "unexpected Recovery certificates")
        actual = [z.read(f) for f in files]
    require(keyset(actual) == keyset(expected) and
            set(map(certificate, actual)) == set(map(certificate, expected)), "wrong Recovery signer")


def stage(source, recovery, built=None):
    require(digest(source) == record("receipt")["zip_sha256"], "reference package")
    original, = recovery_certs(recovery)
    entries = {"crdroid-12-11": certificate(original),
               "velox-engineering": certificate((OUT / "keys/ota.crt").read_bytes())}
    keyset(entries.values())
    recipe = (ROOT / "platform/oneplus12/recovery.mk").read_text()
    paths = [s for s in recipe.split() if s.startswith("vendor/")]
    require(paths == ["vendor/velox/waffle/" + name for name in entries], "unexpected key paths")
    folder = OUT / "recovery-source/vendor/velox/waffle"
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        work = Path(tmp)
        bundle = work / "expected.zip"
        with zipfile.ZipFile(bundle, "x") as z:
            for name, pem in entries.items():
                file = name + ".x509.pem"
                (work / file).write_bytes(pem)
                z.writestr(file, pem)
        check_bundle(bundle, entries.values())
        if built is not None:
            check_bundle(built, entries.values())
        checks = {}
        for name, package in zip(entries, (source, OUT / NAME)):
            checks[name] = verify_regions(package, (work / (name + ".x509.pem")).read_bytes())
            require(all(checks[name].values()), "invalid package signature " + name)
        (work / "recovery.mk").write_text(recipe)
        for file in work.iterdir():
            if file != bundle:
                file.replace(folder / file.name)
    return dict(planned_signers=checks, built_cert_bundle_checked=built is not None,
                recovery_boot_verified=False, sideload_verified=False)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("recovery", type=Path)
    parser.add_argument("--built-otacerts", type=Path)
    args = parser.parse_args()
    print(json.dumps(stage(args.stock, args.recovery, args.built_otacerts), indent=2))
