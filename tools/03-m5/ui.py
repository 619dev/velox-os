"""Drive only QMP input. Read guest evidence, not browser automation endpoints."""

import os
import re
import time
from pathlib import Path

while not Path(os.environ["VELOX_QMP"]).exists():
    time.sleep(0.1)
from display import key, command  # noqa: E402 (opens the QMP socket)

case = os.environ["CASE"]


def log():
    return Path(os.environ["VELOX_PROOF"] + "/serial.log").read_text(errors="replace")


def wait(token, start, timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        s = log()[start:].rpartition("\n")[0]
        if token in s:
            print(token, round(time.monotonic(), 3))
            return s
        time.sleep(0.08)
    raise RuntimeError(token)


def shot(name):
    command(
        "screendump",
        filename=os.environ["VELOX_PROOF"] + "/" + name + ".png",
        format="png",
    )


def event(kind, slot, axis="x", value=0):
    return {
        "type": "mtt",
        "data": {
            "type": kind,
            "slot": slot,
            "tracking-id": 101 + slot if kind != "end" else -1,
            "axis": axis,
            "value": value,
        },
    }


def point(x, y, slot=0, kind="begin"):
    return [
        event(kind, slot),
        event("data", slot, "x", round(x * 32767 / 719)),
        event("data", slot, "y", round(y * 32767 / 1439)),
    ]


def send(*events):
    command("input-send-event", events=list(events))
    time.sleep(0.035)


def down(x, y):
    send(*point(x, y))


def up(slot=0):
    send(event("end", slot))


def tap(x, y):
    down(x, y)
    up()


def click(y, token, x=360, timeout=25):
    time.sleep(0.85)
    pos = len(log())
    tap(x, y)
    wait(token, pos, timeout)
    if token.startswith("V5 native prompt") or token.startswith("V5 decision"):
        wait("W1 present 3", log().index(token, pos), 20)
        time.sleep(0.35)
    return pos


def capture(name):
    time.sleep(1)
    shot(name)


key("ret")
wait("desktop page=Home", 0)
wait("V4 desktop status", 0)
capture("home")
if case == "install":
    click(1244, "V4 desktop status", 136)
    click(1052, "action=21")
    click(1292, "V4 desktop mode")
    click(1172, "V4 desktop preview")
    click(1292, "V4 desktop confirm Installed", timeout=110)
    click(452, "action=0")
pos = click(1244, "V4 desktop open")
wait("V4 application frame", pos, 65)
time.sleep(3)
capture("app")
if case in ("install", "grant"):
    click(280, "V5 native prompt files.pick")
    capture("picker")
    click(1152, "V5 decision DENIED")
    click(420, "V5 native prompt camera.capture")
    capture("camera")
    click(1272, "V5 decision CANCELLED")
    click(280, "V5 native prompt files.pick")
    pos = click(1032, "V5 decision OK")
    wait("V5 storage.commit OK", pos)
    wait("V5 files.read OK", pos)
    time.sleep(2)
    capture("saved")
    key("f2")
    wait("W1 present home", pos)
    click(1244, "V4 desktop status", 136)
    click(932, "action=31")
    capture("settings")
    click(1292, "V4 desktop revoke Access revoked")
elif case == "rounds":
    for i in range(1, 11):
        start = len(log())
        click(420, "V5 native prompt camera.capture")
        click(1152, "V5 decision DENIED")
        click(280, "V5 native prompt files.pick")
        click(1272, "V5 decision CANCELLED")
        click(420, "V5 native prompt camera.capture")
        time.sleep(1)
        key("f2")
        wait("W1 present home", start)
        wait("phase=Frozen", start)
        pos = len(log())
        key("f12")
        wait("M6 foreground slot=3", pos)
        wait("W1 present 3", pos)
        time.sleep(3)
        click(420, "V5 native prompt camera.capture")
        pos = click(1032, "V5 decision OK")
        wait("V5 files.read OK", pos)
        time.sleep(2)
        assert log()[start:].count("V5 storage.commit OK") == 1
        click(280, "V5 native prompt files.pick")
        pos = len(log())
        key("f10")
        wait("desktop page=Locked", pos)
        time.sleep(1.5)
        key("ret")
        wait("desktop page=Home", pos)
        pos = click(1244, "V4 desktop open")
        wait("V5 files.read OK", pos, 65)
        time.sleep(2)
        capture("round" + str(i))
        print("ROUND", i, "PASS")
elif case == "restore":
    wait("V5 files.read OK", pos, 10)
    click(420, "V5 camera.capture UNAVAILABLE")
    time.sleep(2)
    capture("unavailable")
else:
    raise ValueError(case)
if case in ("restore", "rounds"):
    pos = len(log())
    key("end")
    wait("T2 empty id=3", pos)
    wait("W1 present home", pos)
assert not re.search(
    "Kernel panic|W1 engine failure|reason=ui-timeout|layout timed out", log()
)
print("PASS", case)
command("system_powerdown")
