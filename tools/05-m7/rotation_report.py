"""Check public test fixtures and power-off records without emitting key identifiers."""
import csv
import hashlib
import json
from pathlib import Path
import re
import sys
from zipfile import ZipFile


def require(ok, stage):
    if not ok:
        raise ValueError(stage)


def audit(root):
    public = root / "public"
    policies = {p.stem: json.loads(p.read_bytes())["keys"] for p in public.glob("*.json")}
    first, second = policies["dual"]
    require(first["public"] != second["public"], "same signer")
    require(policies == {"dual": [first, second], "base": [first], "fresh": [second],
                         "revoked": [dict(first, revoked=True)]}, "policies")
    for entry in (first, second):
        require(entry["apps"] == ["org.example.review"] and entry["purpose"] == "vapp"
                and entry["revoked"] is False, "key scope")
    identities = [hashlib.sha256(bytes.fromhex(e["public"])).hexdigest() for e in (first, second)]
    packages = {}
    for name, signer, version in [("K1R1", 0, 1), ("K1R2", 0, 2), ("K2R2", 1, 2)]:
        path = public / (name + ".vapp")
        with ZipFile(path) as archive:
            manifest = json.loads(archive.read("manifest.json"))
        require(manifest["signerId"] == identities[signer] and manifest["versionCode"] == version,
                name)
        packages[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    cases = [
        ("seed", "K1R1", "confirm Installed", "install"),
        ("update", "K1R2", "confirm Installed", "upgrade"),
        ("dual", "K1R1", "preview SIGNER_MISMATCH", "keep_original"),
        ("old", "K1R1", "open UNTRUSTED_SIGNER", "block_launch"),
        ("fresh", "K2R2", "confirm Installed", "clean_install"),
    ]
    rows = []
    for case, retained, event, outcome in cases:
        boot = (root / (case + ".log")).read_text()
        host = (root / case / "host.log").read_text()
        serial = (root / case / "serial.log").read_text(errors="replace")
        require(boot.splitlines()[-1] == "PASS " + case and "reboot: Power down" in serial, case)
        require(event in host, case)
        apps = re.findall(r"^dev-org\.example\.review (\d+) (\w+) (\w+)$", boot, re.M)
        require(apps == [(retained[-1], identities[int(retained[1])-1], packages[retained])], case)
        if case == "old":
            require("preview UNTRUSTED_SIGNER" in host and "V4 application frame" not in serial, case)
        else:
            require("W2 handshake" in host, case)
        rows.append((case, retained, outcome, "PASS"))
    return rows


if __name__ == "__main__":
    rows = audit(Path(sys.argv[1]))
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["case", "installed_after", "outcome", "status"])
    writer.writerows(rows)
