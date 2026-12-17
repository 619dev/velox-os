"""Run on the host side of the isolated ARM64 test VM."""
from __main__ import tap, key, wait, log, command, require
from pathlib import Path
import time
import runpy


def step(target, expected):
    start = len(log())
    if isinstance(target, str):
        key(target)
    else:
        tap(*target)
        wait("TAP Desktop", start)
        start = log().index("TAP Desktop", start)
    wait("Shell frame " + expected, start)
    pos = log().index("Shell frame " + expected, start)
    wait("M1 ready", pos)
    return log()[start:]


def snap(name):
    time.sleep(.45)
    command("screendump", filename="/proof/" + name + ".png", format="png")


def unlock():
    step("ret", "Velox")


def open_page(name):
    if name in ("Controls", "Notifications", "Counter"):
        step("f4", "Controls")
        if name == "Counter":
            step((360, 570), name)
        if name == "Notifications":
            step((360, 1180), name)
    elif name == "Recent apps":
        step("f3", name)
    else:
        step((442, 1226), "Settings")
        if name in ("Privacy", "Device"):
            step((360, 1060 if name == "Privacy" else 1180), name)


def lock_body():
    command("screendump", filename="/work/lock-body.ppm")
    # Exclude the two clocks. Compare all panel and launcher pixels below them.
    return Path("/work/lock-body.ppm").read_bytes()[-720*980*3:]


wait("Shell matrix PASS")
reference = lock_body()
unlock()
snap("home")
for i in range(10):
    for name in ("Recent apps", "Controls", "Notifications", "Counter", "Settings", "Privacy", "Device"):
        open_page(name)
        if not i:
            snap(name.replace(" ", "-"))
        if name in ("Privacy", "Device"):
            step("esc", "Settings")
        step("esc", "Velox")
        open_page(name)
        step("f10", "Locked")
        if not i:
            snap("lock-" + name.replace(" ", "-"))
        start = len(log())
        key("f4")
        require("M2 action=" not in log()[start:], "lock bypass")
        for attempt in range(10):
            if lock_body() == reference:
                break
            time.sleep(.08)
        else:
            raise RuntimeError("private content on locked screen")
        unlock()
    print("Shell cycle PASS", i+1)
runpy.run_path("/src/tools/02-m3/settings.py", init_globals=globals())
