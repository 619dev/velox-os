"""Read-only admission check for an independently provisioned SHA-256 NV record."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

for mod in ("06-m3", "06-m4", "06-m6", "06-m8"):
    sys.path.append(str(Path(__file__).resolve().parents[1] / mod))

from vault import Vault
from tpm_status import ensure_available

INDEX = "0x1500020"
DEVICE = "device:/dev/tpmrm0"


def read_nv(expected_name, transport=DEVICE, *, index=INDEX):
    if index not in (INDEX, "0x1500022"):
        raise ValueError("unexpected digest index")

    def read(command, *options):
        return subprocess.run([command, "-T", transport, *options, index], stdout=subprocess.PIPE,
                              check=True, timeout=10).stdout

    public = read("tpm2_nvreadpublic").decode()
    if (not re.fullmatch(r"000b[0-9a-f]{64}", expected_name)
            or re.findall(r"^  name: (.+)$", public, re.M) != [expected_name]
            or "  size: 32\n" not in public
            or "    friendly: ownerwrite|authread|written\n" not in public):
        raise ValueError("unexpected NV definition")
    ensure_available(transport)
    value = read("tpm2_nvread", "-s", "32")
    if len(value) != 32:
        raise ValueError("invalid NV length")
    return value


class GuardedVault(Vault):
    def __init__(self, media, trusted, read_pin):
        super().__init__(media, trusted)
        self.read_pin = read_pin

    def read(self):
        raw = self.head.read_bytes()
        if hashlib.sha256(raw).digest() != self.read_pin():
            raise ValueError("uncommitted or stale head")
        return json.loads(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="NV Name from independent provisioning")
    parser.add_argument("media", type=Path)
    parser.add_argument("authority", type=Path)
    parser.add_argument("generation", type=int)
    args = parser.parse_args()
    GuardedVault(args.media, args.authority, lambda: read_nv(args.name)).ready(args.generation)
    print("NV digest and recovered volume agree")
