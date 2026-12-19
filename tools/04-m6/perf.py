"""Fresh Notes processes on both ordinary images. No diagnostic frame markers."""

import os
import time
from driver import wait, key, log, command, tap, click
from display import capture

for n in range(1, int(os.environ["REPS"]) + 1):
    time.sleep(1)
    p = len(log())
    start = time.monotonic()
    tap(360, 1244)
    wait("V4 application frame", p, 90)
    wait("V5 storage.get OK", p)
    click(590, "N6 input focused")
    print("MEASURE", n, "cold", time.monotonic() - start)
    time.sleep(1)
    p = len(log())
    start = time.monotonic()
    key("f8")
    wait("M6 foreground slot=1", p)
    capture("native", 360, 348, "475569")
    print("MEASURE", n, "switch", time.monotonic() - start)
    wait("W1 group frozen=true", p)
    time.sleep(1)
    p = len(log())
    start = time.monotonic()
    key("f12")
    wait("M6 foreground slot=3", p)
    wait("W1 group frozen=false", p)
    click(590, "N6 input focused")
    print("MEASURE", n, "resume", time.monotonic() - start)
    time.sleep(1)
    p = len(log())
    key("end")
    wait("T2 empty id=3", p)
    time.sleep(2)
print("PASS", os.environ["CASE"])
command("system_powerdown")
