"""Read-only swtpm restart preflight. Exit 75 means keep the simulator running."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m14"))
from board_gate import Locked, wait_ready, clock_info, clean_policy


def ready(transport, budget):
    before = clock_info(transport)
    state = wait_ready(transport, budget, drain=True)
    if clock_info(transport) != before:
        raise ValueError("TPM reset or clock state changed during recovery")
    policy = clean_policy(state)
    if clean_policy(wait_ready(transport, 0, drain=True)) != policy:
        raise ValueError("TPM policy changed at restart boundary")
    return policy


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("socket", type=Path)
    parser.add_argument("--wait", type=int, default=0)
    args = parser.parse_args()
    if not args.socket.is_socket() or "," in str(args.socket):
        parser.error("expected local swtpm socket")
    try:
        ready("swtpm:path=" + str(args.socket), args.wait)
    except Locked as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(75)
    print("No residual failures. Use orderly TPM shutdown.")
