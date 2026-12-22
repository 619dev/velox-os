"""Offline comparison of synchronized UART and rail captures against a fixture profile."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m9"))
from board_review import one, review


def verify(profile, capture, raw):
    if not profile["board_id"].strip() or profile["board_id"] != capture["board_id"]:
        raise ValueError("board identity")
    if [hashlib.sha256(b).hexdigest() for b in raw] != capture["uart_sha256"]:
        raise ValueError("UART mismatch")
    logs = [b.decode().replace("\r", "") for b in raw]
    review(profile["model"], profile["partuuid"], profile["root"], logs, power_cut=True)
    for log in logs:
        if one(r"V4 ready volume=(\S+)", log) != profile["volume"]:
            raise ValueError("volume mismatch")
        if "QEMU" in log.upper() or log.count("Linux version ") != 1:
            raise ValueError("ambiguous boot")
    after = logs[1]
    journal = f'EXT4-fs ({profile["data"]}): recovery complete'
    if profile["data"] == profile["root"] or after.index(journal) > after.index("V4 ready volume="):
        raise ValueError("data journal")
    low, high, dwell, gap = (profile[k] for k in ("off_mv", "on_mv", "dwell_ms", "max_gap_ms"))
    start, end = capture["last_read_ms"], capture["next_boot_ms"]
    samples = capture["samples"]
    if (any(type(i) is not int for i in (low, high, dwell, gap, start, end))
            or not (0 <= low < high and 0 < gap <= dwell and 0 <= start < end)
            or len(samples) < 4):
        raise ValueError("invalid limits")
    previous = None
    states = []
    off = []
    for t, mv in samples:
        if (type(t) is not int or type(mv) is not int or t < 0 or mv < 0
                or previous is not None and not 0 < t - previous <= gap):
            raise ValueError("invalid sample or gap")
        previous = t
        if mv <= low:
            off.append(t)
        state = "0" if mv <= low else "1" if mv >= high else "-"
        if not states or states[-1] != state:
            states.append(state)
    if ("".join(states) not in ("101", "1-01", "10-1", "1-0-1")
            or not start <= samples[0][0] < samples[-1][0] <= end
            or off[-1] - off[0] < dwell):
        raise ValueError("missing sustained power loss between UART events")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("profile", "capture", "before", "after"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    verify(json.loads(args.profile.read_text()), json.loads(args.capture.read_text()),
           [args.before.read_bytes(), args.after.read_bytes()])
    print("Trace consistent. Physical identity, instrument and signed images still require review.")
