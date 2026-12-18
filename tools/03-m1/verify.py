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
    return Path("/work/serial.log").read_text(errors="replace")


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
    command("screendump", filename="/proof/" + name + ".png", format="png")


def step(k, token):
    pos = len(log())
    key(k)
    wait(token, pos)
    return pos


last_launch = 0


def launch():
    global last_launch
    # Keep pacing below the existing 3 starts per rolling minute.
    time.sleep(max(0, last_launch + 21 - time.monotonic()))
    start = last_launch = time.monotonic()
    if case == "editing":
        pos = len(log())
        tap(136, 1244)
        wait("M6 foreground slot=3", pos)
    else:
        pos = step("f12", "M6 foreground slot=3")
    token = "W1 DOM verified view=720x476"
    wait(token, pos)
    wait("W1 present 3", log().index(token, pos))
    print("cold", round(time.monotonic() - start, 3))
    time.sleep(0.65)


def close():
    pos = step("end", "T2 empty id=3")
    wait("M4 focus=desktop", pos)
    assert "reason=closed" in log()[pos:]
    time.sleep(0.45)


def switch():
    pos = step("f8", "M6 foreground slot=1")
    wait("W1 present 1", pos)
    time.sleep(0.4)
    step("ret", "M4 count=")
    time.sleep(0.3)


def resume():
    pos = step("f12", "M6 foreground slot=3")
    wait("W1 present 3", pos)
    time.sleep(0.7)
    return pos


def cycles():
    for i in range(30):
        launch()
        step("n", "preedit=true")
        switch()
        resume()
        close()
        print("CYCLE", i + 1)


def freeze():
    launch()
    for i in range(10):
        start = len(log())
        switch()
        wait("W1 group frozen=true", start)
        time.sleep(30.5)
        resume()
        s = wait("W1 group frozen=false", start)
        pairs = re.findall(
            r"W1 group frozen=(?:true|false) members=(\d+) beats=(\d+)", s
        )
        assert len(pairs) == 2 and pairs[0] == pairs[1] and int(pairs[0][0]) > 3, pairs
        step("n", "preedit=true")
        key("i")
        step("1", "preedit=false")
        print("FREEZE", i + 1, pairs)
    close()


def faults():
    for i in range(5):
        for kind, k, reason in [
            ("page", "insert", "ui-timeout"),
            ("renderer", "delete", "exit"),
            ("host", "scroll_lock", "exit"),
        ]:
            launch()
            pos = step(k, "W1 inject " + kind)
            started = time.monotonic()
            home = step("f2", "W1 present home")
            elapsed = time.monotonic() - started
            assert elapsed < 1, elapsed
            if kind == "page":
                # The frozen watchdog is intentionally paused. Resume promptly.
                resume()
            s = wait("T2 empty id=3", pos, 28)
            assert (
                "reason=" + reason in s or (kind != "page" and "reason=protocol" in s)
            ) and "W1 present home" in log()[home:]
            switch()
            step("f2", "W1 present home")
            print("FAULT", i + 1, kind, elapsed)
            time.sleep(0.6)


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


def physical(turn, x, y):
    return [(x, y), (719 - y, x), (719 - x, 1439 - y), (y, 1439 - x)][turn]


def editing():
    launch()
    for i in range(20):
        turn = i % 4
        wide = turn % 2 == 1
        # Select the previous round's data before replacing it.
        if i:
            step("home", "selection=true")
        pos = step("n", "preedit=true")
        key("i")
        time.sleep(0.6)
        step("1", "utf16=1 emoji=false")
        step("home", "selection=true")
        step("pgup", "W1 copy nonempty=true")
        step("right", "selection=false")
        step("pgdn", "utf16=2 emoji=false")
        pos = len(log())
        tap(*physical(turn, 302, 138))
        wait("utf16=4 emoji=true", pos)
        time.sleep(0.6)
        if i < 2:
            shot("emoji" + str(i))
        step("esc", "view=1440x318" if wide else "view=720x1038")
        time.sleep(0.6)
        pos = len(log())
        x = 610 if wide else 360
        down(*physical(turn, x, 470 if wide else 850))
        send(*point(*physical(turn, x, 240 if wide else 480), 0, "update"))
        up()
        wait("scroll=96", pos)
        pos = step("f6", f"turn={(turn + 1) % 4}")
        wait("view=720x476" if wide else "view=1440x92", pos)
        time.sleep(0.5)
        print("EDIT", i + 1, turn)
    close()


def pilot():
    launch()
    shot("web")
    key("n")
    step("i", "preedit=true")
    step("1", "utf16=1")
    time.sleep(0.6)
    shot("edit")
    switch()
    resume()
    close()


if case == "audit":
    for uid in [61008, 61009]:
        wait(
            f"W1 isolation uid={uid} directory origin cache cookie device PASS", 0, 110
        )
    wait("W1 identities PASS", 0)
    print("PASS audit")
    command("system_powerdown")
    raise SystemExit
step("ret", "desktop page=Home")
time.sleep(0.8)
shot("home")
{
    "editing": editing,
    "pilot": pilot,
    "cycles": cycles,
    "freeze": freeze,
    "faults": faults,
}[case]()
step("f10", "desktop page=Locked")
print("PASS", case)
command("system_powerdown")
