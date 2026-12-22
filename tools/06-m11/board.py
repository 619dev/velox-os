"""Read-only cross-check of an offline recovery snapshot, TPM NV, UART and power rail."""
import argparse
import json
from pathlib import Path
import re

from nv_recovery import GuardedVault, read_nv, select
from power_review import verify
from board_review import one
from selector import Selector
from uuid import UUID


def bind(profile, capture, raw, record):
    verify(profile, capture, raw)
    marker = record["marker"]
    if (not isinstance(marker, str) or not re.fullmatch("[a-f0-9]{64}", marker)
            or record["slot"] != "B" or record["hashes"]["B"] != profile["slot_b_sha256"]
            or not re.fullmatch("[a-f0-9]{64}", profile["slot_b_sha256"])):
        raise ValueError("slot or checkpoint mismatch")
    observations = capture["observations"]
    if len(observations) != 2 or len({UUID(o["boot_id"]) for o in observations}) != 2:
        raise ValueError("distinct boot IDs required")
    for obs in observations:
        if (not UUID(obs["boot_id"]).int or obs["model"] != profile["model"]
                or obs["partuuid"] != profile["partuuid"] or obs["marker"] != marker
                or obs["root"] != profile["root"]):
            raise ValueError("running board identity")
    for data in raw:
        log = data.decode().replace("\r", "")
        args = one(r"Kernel command line: (.+)$", log).split()
        if [s for s in args if s.startswith("velox.checkpoint=")] != ["velox.checkpoint=" + marker]:
            raise ValueError("checkpoint binding")
        if any(s in log for s in ("ERROR:dbus/", "Failed to initialize cpuinfo",
                                  "devtools_pipe_handler", "W1 engine failure")):
            raise ValueError("browser error")
    after = raw[1]
    pos = after.index(b"V5 files.read OK")
    for event in (b"W1 browser closed cleanly", b"M4 closed pid=", b"T2 empty id=3", b"reboot: Power down"):
        pos = after.index(event, pos) + len(event)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("profile", "capture", "before", "after", "media", "authority"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    profile = json.loads(args.profile.read_text())
    generation = profile["generation"]
    if type(generation) is not int or generation < 1:
        raise ValueError("generation")
    store = GuardedVault(args.media, args.authority, lambda: read_nv(profile["nv_name"]))
    store.head = select(args.authority, store.read_pin())
    record = store.ready(generation)
    if not Selector(args.media, record["hashes"]).valid("B"):
        raise ValueError("slot B snapshot")
    bind(profile, json.loads(args.capture.read_text()),
         [args.before.read_bytes(), args.after.read_bytes()], record)
    print("Consistent snapshot, NV and traces. Independent board and instrument review required.")
