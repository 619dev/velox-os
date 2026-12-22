"""Cross-check the guest's raw TPM parser with the board's existing NV profile."""
import argparse
import json
import os
from pathlib import Path
import sys

from gate import read
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m14"))
from board_gate import DEVICE, clean_policy, clock_info, pin, status


def verify(profile, fd):
    if not profile.get("odd_nv_name"):
        raise ValueError("alternating NV profile required")
    clock = clock_info(DEVICE)
    policy = clean_policy(status(DEVICE))
    expected = (0, False, policy["limit"], policy["interval"])
    if read(fd, False) != expected:
        raise ValueError("public status disagreement")
    digest = pin(profile)
    if (read(fd, False) != expected or clean_policy(status(DEVICE)) != policy
            or clock_info(DEVICE) != clock):
        raise ValueError("unstable TPM during NV verification")
    return dict(clock=clock, policy=policy, generation=profile["generation"],
                nv_sha256=digest.hex(), physical_power_cut="pending", release_approved=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    args = parser.parse_args()
    fd = os.open("/dev/tpmrm0", os.O_RDWR | os.O_NOFOLLOW)
    try:
        print(json.dumps(verify(json.loads(args.profile.read_text()), fd), sort_keys=True))
    finally:
        os.close(fd)
