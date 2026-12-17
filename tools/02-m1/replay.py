"""PJD110 Type-B snapshots: relative microseconds, slot 0 and slot 1."""
import hashlib
import json
from pathlib import Path
import re
import sys
import time


def frames():
    data = Path(__file__).with_name("pjd110.json").read_bytes()
    digest = "60277e44bf8dda2d1f9ea3293d15a46ed55762525a77e80697ed32fe1431d8fa"
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("PJD110 fixture checksum mismatch")
    rows = json.loads(data)
    previous = {}
    last = 0
    for stamp, *slots in rows:
        active = {i: xy for i, xy in enumerate(slots) if xy is not None}
        if (previous and stamp <= last) or (not previous and stamp != 0):
            raise ValueError("invalid gesture timestamp")
        yield (stamp - last) / 1e6, previous, active
        previous = active
        last = stamp if active else 0
    if previous or len(rows) != 747:
        raise ValueError("incomplete fixture")


def run(event, point, send, rotate, log, wait):
    for turn in range(4):
        wait(f"M1 ready rev={turn+1} app=true")
        start = len(log())
        ups = 0
        for delay, previous, active in frames():
            # send() already reserves 35 ms for TCG and serial output.
            time.sleep(max(0, delay - .035))
            batch = []
            for slot in sorted(previous.keys() | active.keys()):
                if slot not in active:
                    batch.append(event("end", slot))
                    ups += 1
                elif active[slot] != previous.get(slot):
                    x, y = active[slot]
                    kind = "update" if slot in previous else "begin"
                    batch.extend(point(x * 719 / 23040, y * 1439 / 50688, slot, kind))
            if batch:
                send(*batch)
        deadline = time.monotonic() + 12
        while log()[start:].count("MT Counter up ") < ups:
            if time.monotonic() > deadline:
                raise TimeoutError(f"missing release at turn {turn}")
            time.sleep(.1)
        print("PJD110 sent", turn, "releases", ups)
        rotate(True)


def expected(turn):
    for _, previous, active in frames():
        for slot in sorted(previous.keys() | active.keys()):
            if slot not in active:
                yield "up", slot, ()
            elif active[slot] != previous.get(slot):
                x, y = active[slot]
                u = x * 359.5 / 23040
                v = y * 719.5 / 50688
                positions = [(u, v), (v, 359.5-u), (359.5-u, 719.5-v), (719.5-v, u)]
                yield "move" if slot in previous else "down", slot, positions[turn]


def audit(root):
    serial = (root / "serial.log").read_text(errors="replace")
    host = (root / "host.log").read_text()
    if "02-01 PASS clean shutdown" not in host or serial.count("restarts=0") != 3:
        raise ValueError("guest health")
    if serial.count("M4 connected") != 1 or serial.count("TAP Desktop") != 2:
        raise ValueError("unexpected window or launcher action")
    trace = serial.split("M4 connected", 1)[1]
    if any(token in trace for token in ("MT Desktop", "M2 action=", "M1 cancel", "M1 desync",
                                        "timed out", "MT Counter cancel", "FAIL")):
        raise ValueError("unexpected input, cancellation or fault")
    if trace.count("TAP ") != 1:
        raise ValueError("unexpected number of taps")
    before, after = trace.split("TAP ", 1)
    if (set(re.findall(r"M4 count=(\d+)", before)) != {"0"} or
            set(re.findall(r"M4 count=(\d+)", after)) != {"1"}):
        raise ValueError("unexpected Counter state")
    parts = re.split(r"M1 rotate rev=\d+ turn=\d+", trace)
    if len(parts) != 5 or "MT Counter" in parts[-1]:
        raise ValueError("incomplete rotation cycle")
    for turn, part in enumerate(parts[:4]):
        if f"M1 ready rev={turn+1} app=true" not in part:
            raise ValueError("missing ready frame")
        received = re.findall(r"MT Counter ([^\r\n]+)", part)
        # The fifth tap at 270 degrees falls within the landscape Add
        # rectangle [392,688) x [120,176) in logical coordinates.
        actions = re.findall(r"(?:MT|TAP) Counter [^\r\n]+", part)
        if turn == 3:
            if actions[10] != "TAP Counter 0" or actions[9] != "MT Counter up 0":
                raise ValueError("expected Add after top midpoint release")
            x, y = map(float, actions[8].split()[-2:])
            if not (392 <= x < 688 and 120 <= y < 176):
                raise ValueError("Add outside its hit rectangle")
        worst = 0
        for index, (line, target) in enumerate(zip(received, expected(turn), strict=True)):
            kind, slot, *coords = line.split()
            action, contact, position = target
            if (kind, int(slot)) != (action, contact):
                raise ValueError((turn, index, line, target))
            for value, reference in zip(coords, position, strict=True):
                error = abs(float(value) - reference)
                if not error <= 1:
                    raise ValueError((turn, index, line, target))
                worst = max(worst, error)
        print(f"PASS PJD110 angle={90*turn} events={len(received)} max_error={worst:.5f}")


if __name__ == "__main__":
    audit(Path(sys.argv[1]))
