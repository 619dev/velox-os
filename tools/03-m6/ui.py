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


def install(index, upgrade=False):
    click(1244, "V4 desktop status", 136)
    if not upgrade:
        click(1052, "action=21")
        click(1292, "V4 desktop mode")
    for _ in range(index - 1):
        click(812 if upgrade else 1292, "action=23")
    click(692 if upgrade else 1172, "V4 desktop preview")
    capture("permissions")
    pos = click(1292, "V4 desktop confirm Installed", timeout=110)
    assert "V4 trial verified" in log()[pos:]
    click(452, "action=0")


def launch():
    pos = click(1244, "V4 desktop open")
    wait("V4 application frame", pos, 70)
    time.sleep(6)
    capture("app")
    return pos


def hide():
    click(136, "W1 DOM verified", 528)
    time.sleep(1.5)


def compose():
    pos = len(log())
    for k in "nihao":
        key(k)
    wait("preedit=true", pos)
    capture("preedit")
    pos = len(log())
    key("1")
    wait("utf16=2", pos)
    wait("V5 storage.commit OK", pos)
    capture("typed")
    hide()


if case in ("react", "vue", "cold"):
    if case != "cold":
        install(5 if case == "react" else 6)
    pos = launch()
    if case == "cold":
        wait("N6 test COLD", pos, 120)
    else:
        for i in range(1, 11):
            wait(f"N6 test DENY {i}", pos)
            click(266, "V5 native prompt camera.capture")
            pos = click(1152, "V5 decision DENIED")
            wait(f"N6 test ALLOW {i}", pos)
            click(266, "V5 native prompt camera.capture")
            pos = click(1032, "V5 decision OK")
            wait(f"N6 test PASS {i}", pos, 90)
            print("AB", i, "PASS")
        wait("N6 test COMPLETE", pos)
elif case == "create":
    install(1)
    launch()
    click(276, "V4 input delivered", 560)
    capture("editor")
    click(590, "N6 input focused")
    time.sleep(1)
    compose()
    capture("saved")
elif case == "typing":
    install(9)
    launch()
    click(276, "V4 input delivered", 560)
    time.sleep(1)
    click(590, "N6 input focused")
    time.sleep(1)

    def step(k, token):
        p = len(log())
        key(k)
        wait(token, p, 25)
        return p

    compose()
    click(590, "N6 input focused")
    time.sleep(1)
    for i in range(40):
        step("home", "selection=true")
        step("n", "preedit=true")
        key("i")
        time.sleep(0.45)
        step("1", "utf16=1 emoji=false")
        step("semicolon", "utf16=3 emoji=true")
        p = step("ret", "utf16=4 emoji=true")
        wait("V5 storage.commit OK", p, 30)
        wait("N6 test EDIT SAVED", p, 30)
        if i < 2:
            capture("turn" + str(i))
        p = step("f6", f"turn={(i + 1) % 4}")
        wait("view=720x1038" if i % 2 else "view=1440x318", p, 25)
        time.sleep(0.8)
        t = (i + 1) % 4
        x, y = (360, 1290) if i % 2 else (720, 570)
        p = len(log())
        tap(*[(x, y), (719 - y, x), (719 - x, 1439 - y), (y, 1439 - x)][t])
        wait("view=720x476" if i % 2 else "view=1440x92", p, 25)
        print("EDIT", i + 1, i % 4, "PASS")
    hide()
    capture("done")
elif case == "suite":
    install(7)
    p = launch()
    wait("N6 test SUITE 0 1 100 48 PASS", p, 300)
    capture("matrix")
elif case == "upgrade":
    install(2, True)
    pos = launch()
    wait("V5 storage.get OK", pos)
    assert "V5 decision" not in log()[pos:]
    for x, op in [(256, "files.pick"), (90, "camera.capture")]:
        click(1144, "V5 native prompt " + op, x)
        capture(op.split(".")[0])
        p = click(1032, "V5 decision OK")
        wait("V5 storage.commit OK", p)
        wait("V5 files.release OK", p)
        time.sleep(2)
    capture("two")
    click(1144, "V5 files.read OK", 440)
    time.sleep(2)
    capture("preview")
    click(898, "V5 storage.commit OK", 565)
    time.sleep(2)
    capture("one")
elif case == "removed":
    pos = launch()
    key("f2")
    wait("W1 present home", pos)
    wait("phase=Frozen", pos)
    install(8, True)
    assert "T2 empty id=3" in log()[pos:]
    pos = launch()
    wait("N6 test REMOVED PASS", pos)
    assert "V5 camera.capture NOT_DECLARED" in log()[pos:]
    capture("removed")
elif case == "restore":
    launch()
else:
    raise ValueError(case)
pos = len(log())
key("end")
wait("T2 empty id=3", pos)
assert not re.search(
    "Kernel panic|W1 engine failure|reason=ui-timeout|layout timed out", log()
)
print("PASS", case)
command("system_powerdown")
