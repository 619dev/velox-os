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


def click(y, token, x=360, timeout=14):
    time.sleep(0.85)
    pos = len(log())
    tap(x, y)
    wait(token, pos, timeout)
    return pos


def capture(name):
    time.sleep(1)
    shot(name)


def launch(version, background=False):
    pos = click(1244, "V4 desktop open")
    wait(f"version={version}", pos, 65)
    wait("V4 application frame", pos, 65)
    wait("W1 present 3", log().index("V4 application frame", pos))
    time.sleep(2)
    capture("application")
    pos = click(540, "V4 input delivered")
    wait("V4 application frame", pos)
    wait("W1 present 3", log().index("V4 application frame", pos))
    time.sleep(1)
    capture("clicked")
    pos = len(log())
    if background:
        key("f2")
        wait("W1 present home", pos)
        return
    key("end")
    wait("T2 empty id=3", pos, 15)
    wait("W1 present home", pos, 15)


key("ret")
wait("desktop page=Home", 0)
wait("V4 desktop status", 0, 15)
capture("home")
if case in ("readonly", "missing", "damaged", "incompatible"):
    click(1244, "V4 desktop status Storage unavailable", 136)
    capture("restricted")
    click(1172, "action=0")
    pos = len(log())
    time.sleep(1)
    key("f8")
    wait("M6 foreground slot=1", pos)
    key("ret")
    wait("M4 count=1", pos)
elif case == "cycles":
    click(1244, "V4 desktop status", 136)
    click(1052, "action=21")
    click(1292, "V4 desktop mode")

    def admit(y):
        click(y, "V4 desktop preview  installed=")
        pos = click(1292, "V4 desktop confirm Installed", timeout=100)
        assert "V4 trial verified" in log()[pos:]

    def erase():
        click(1172, "action=28")
        click(1292, "V4 desktop remove Removed")

    for i in range(1, 11):
        click(1172, "V4 desktop preview  installed=")
        click(1172, "action=0")
        admit(1172)
        click(932, "action=23")
        admit(812)
        click(1052, "V4 desktop clear Cache cleared")
        erase()
        for _ in range(4):
            click(1292, "action=23")
        admit(1172)
        erase()
        print("CYCLE", i)
    assert log().count("V4 trial verified") == 30
elif case == "full":
    click(1244, "V4 desktop status", 136)
    click(932, "action=23")
    click(812, "V4 desktop preview Not enough space")
    capture("full")
    click(572, "action=0")
    launch(1)
elif case == "install":
    click(1244, "V4 desktop status", 136)
    capture("apps")
    click(1052, "action=21")
    click(1292, "V4 desktop mode")
    click(1172, "V4 desktop preview")
    capture("confirm")
    click(1172, "action=0")
    click(1172, "V4 desktop preview")
    pos = click(1292, "V4 desktop confirm Installed", timeout=100)
    assert "V4 trial verified" in log()[pos:]
    capture("installed")
    click(572, "action=0")
    capture("launcher")
    launch(1)
elif case == "update":
    click(1244, "V4 desktop status", 136)
    click(932, "action=23")
    click(812, "V4 desktop preview")
    capture("upgrade")
    pos = click(1292, "V4 desktop confirm Installed", timeout=100)
    assert "V4 trial verified" in log()[pos:]
    click(1052, "V4 desktop clear Cache cleared")
    click(572, "action=0")
    launch(2)
elif case == "reject":
    click(1244, "V4 desktop status", 136)
    click(812, "V4 desktop preview Version conflict")
    click(932, "action=23")
    click(812, "V4 desktop preview Version conflict")
    click(932, "action=23")
    click(812, "V4 desktop preview  installed=")
    click(1292, "V4 desktop confirm Launch failed", timeout=100)
    capture("rollback")
    for error in ("RESOURCE_MISMATCH", "BAD_SIGNATURE"):
        click(932, "action=23")
        pos = click(812, "V4 desktop preview Invalid package")
        assert error in log()[pos:]
    click(572, "action=0")
    launch(2)
elif case == "disable":
    launch(2, True)
    click(1244, "V4 desktop status", 136)
    pos = click(692, "V4 desktop mode  installed=false dev=false")
    assert "T2 empty id=3" in log()[pos:]
    capture("disabled")
    click(1052, "action=21")
    click(1292, "V4 desktop mode  installed=true dev=true")
elif case == "remove":
    click(1244, "V4 desktop status", 136)
    click(1172, "action=28")
    capture("remove")
    click(1292, "V4 desktop remove Removed")
    click(1052, "V4 desktop mode")
    click(932, "action=0")
    capture("removed")
elif case == "restore":
    launch(2)
else:
    raise ValueError(case)
assert not re.search(
    "Kernel panic|W1 engine failure|M5 revoke focus|reason=ui-timeout|layout timed out",
    log(),
)
print("PASS", case)
command("system_powerdown")
