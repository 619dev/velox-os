"""Read-only series review. Each pair must come from a distinct physical cut."""
import argparse
import json
from pathlib import Path
import re
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m12"))
from hardware import verify, pin


def check_series(profile, captures):
    if len(captures) < 2:
        raise ValueError("at least two captures required")
    ids, uart = set(), set()
    end = None
    for capture, raw in captures:
        if len(raw) != 2 or len(capture["observations"]) != 2 or len(capture["uart_sha256"]) != 2:
            raise ValueError("capture pair")
        if capture["instrument"] != profile["instrument"] or not profile["instrument"].strip():
            raise ValueError("wrong instrument")
        if end is not None and capture["last_read_ms"] <= end:
            raise ValueError("overlapping power traces")
        end = capture["next_boot_ms"]
        for obs, digest, log in zip(capture["observations"], capture["uart_sha256"], raw):
            identity = UUID(obs["boot_id"])
            if not identity.int or identity in ids or digest in uart:
                raise ValueError("reused boot evidence")
            ids.add(identity)
            uart.add(digest)
            # The console collector records the running boot ID before the read.
            markers = re.findall(rb"^M613 boot_id=([a-f0-9-]+)\r?$", log, re.M)
            if markers != [str(identity).encode()] or log.index(b"M613 boot_id=") >= log.index(b"V5 files.read OK"):
                raise ValueError("UART boot identity mismatch")
            if b"start operation timed out" in log or b"watchdog timeout" in log.lower():
                raise ValueError("service timeout")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("profile", "media", "authority"):
        parser.add_argument(field, type=Path)
    parser.add_argument("runs", nargs="+", type=Path)
    args = parser.parse_args()
    profile = json.loads(args.profile.read_text())
    if not profile.get("odd_nv_name"):
        parser.error("alternating NV profile required")
    captures = [(json.loads((d / "capture.json").read_text()),
                 [(d / name).read_bytes() for name in ("before.log", "after.log")]) for d in args.runs]
    check_series(profile, captures)
    initial = pin(profile)
    for capture, raw in captures:
        verify(profile, capture, raw, args.media, args.authority)
        if pin(profile) != initial:
            raise ValueError("changed checkpoint between runs")
    print(len(captures), "consistent pairs. Physical provenance and release approval still require review.")
