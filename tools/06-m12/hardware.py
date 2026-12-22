"""Read-only target evidence for a committed checkpoint. Never provisions a chip."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m11"))
from board import bind, GuardedVault, select, Selector, read_nv
from nv_guard import DEVICE
from tpm_status import ensure_available
from observe import observe

COUNTER = "0x1500021"


def counter(name, transport):
    def run(command, *options):
        return subprocess.run([command, "-T", transport, *options, COUNTER], check=True,
                              stdout=subprocess.PIPE, timeout=10).stdout
    public = run("tpm2_nvreadpublic").decode()
    if (not re.fullmatch("000b[0-9a-f]{64}", name)
            or re.findall(r"^  name: (.+)$", public, re.M) != [name]
            or "    friendly: ownerwrite|nt=0x1|authread|written\n" not in public
            or "  size: 8\n" not in public):
        raise ValueError("unexpected counter definition")
    ensure_available(transport)
    raw = run("tpm2_nvread", "-s", "8")
    if len(raw) != 8:
        raise ValueError("short counter")
    return int.from_bytes(raw, "big")


def pin(profile, transport=DEVICE):
    generation = profile["generation"]
    if type(generation) is not int or not 0 < generation < 2**64:
        raise ValueError("invalid generation")
    value = counter(profile["counter_name"], transport)
    if "odd_nv_name" in profile and value % 2:
        digest = read_nv(profile["odd_nv_name"], transport, index="0x1500022")
    else:
        digest = read_nv(profile["nv_name"], transport)
    if value != generation or counter(profile["counter_name"], transport) != value:
        raise ValueError("stale or changing generation")
    return digest


def validate_observation(profile, obs, digest):
    if (not re.fullmatch("[0-9a-f]{64}", profile["serial_sha256"])
            or obs["serial_sha256"] != profile["serial_sha256"]
            or obs["nv_sha256"] != digest.hex() or obs["generation"] != profile["generation"]):
        raise ValueError("board identity or NV mismatch")


def collect(profile):
    result = observe(Path("/"))
    serial = Path("/sys/firmware/devicetree/base/serial-number").read_bytes().rstrip(b"\0")
    if not serial.strip():
        raise ValueError("missing device identity")
    digest = pin(profile)
    result.update(serial_sha256=hashlib.sha256(serial).hexdigest(),
                  nv_sha256=digest.hex(), generation=profile["generation"])
    validate_observation(profile, result, digest)
    return result


def verify(profile, capture, raw, media, authority):
    digest = pin(profile)
    for obs in capture["observations"]:
        validate_observation(profile, obs, digest)
    store = GuardedVault(media, authority, lambda: pin(profile))
    store.head = select(authority, digest)
    record = store.ready(profile["generation"])
    if not Selector(media, record["hashes"]).valid("B"):
        raise ValueError("slot B snapshot")
    bind(profile, capture, raw, record)
    if pin(profile) != digest:
        raise ValueError("NV changed during review")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    commands.add_parser("observe").add_argument("profile", type=Path)
    check = commands.add_parser("verify")
    for field in ("profile", "capture", "before", "after", "media", "authority"):
        check.add_argument(field, type=Path)
    args = parser.parse_args()
    profile = json.loads(args.profile.read_text())
    if args.mode == "observe":
        print(json.dumps(collect(profile), sort_keys=True))
    else:
        verify(profile, json.loads(args.capture.read_text()),
               [args.before.read_bytes(), args.after.read_bytes()], args.media, args.authority)
        print("Evidence consistent. Independent hardware and power review required.")
