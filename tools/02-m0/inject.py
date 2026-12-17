"""Drive the two independent QEMU Type-B slots, then replay the 0.1 keyboard path."""
from pathlib import Path
import time
import os
from display import command, capture, key

def wait_for(token, duration=45):
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        log = Path("/work/serial.log").read_text(errors="replace")
        if token in log:
            return
        if "M0 guest failed" in log:
            break
        time.sleep(.1)
    raise RuntimeError(token)

def event(kind, slot, axis="x", value=0):
    return {"type": "mtt", "data": {"type": kind, "slot": slot,
            "tracking-id": 101 + slot if kind != "end" else -1, "axis": axis, "value": value}}

def point(slot, x, y, kind):
    return [event(kind, slot), event("data", slot, "x", x), event("data", slot, "y", y)]

if os.environ["BASELINE"] == "1":
    wait_for("M0 memory velox-desktop")
else:
    wait_for("M0 libinput ready")
    for frame in (point(0, 6000, 8000, "begin")+point(1, 26000, 24000, "begin"),
                  point(1, 15000, 16000, "update"), point(0, 20000, 18000, "update"),
                  [event("end", 0)], [event("end", 1)]):
        command("input-send-event", events=frame)
        time.sleep(.25)
    wait_for("M0 watchdog=expired", 60)
key("ret")
capture("home", 360, 1170, "ffffff")
for i in range(2):
    key("ret")
    capture(f"zero{i}", 360, 348, "475569", digit="ffffff")
    key("ret")
    capture(f"one{i}", 360, 348, "005bb8", digit="15202b")
    key("esc")
    capture(f"back{i}", 114, 1165, "005bb8")
key("f12")
