"""QMP integration suite, run by the M1 fixture after Counter opens."""
import time
from display import command
from __main__ import (capture, click, key, tap, down, up, send, point, log,
                      wait, require)


def mark():
    return len(log())


def move(x, y):
    send(*point(x, y, 0, "update"))


def action(name, start):
    wait("M2 action=" + name, start)
    time.sleep(.85)


def cancelled(start):
    wait("MT Counter cancel", start)
    trace = log()[start:]
    require(trace.count("MT Counter cancel") == 1 and "MT Counter up" not in trace
            and "TAP " not in trace, trace[-800:])


def resume():
    start = mark()
    tap(114, 1226)
    action("Resume", start)
    wait("M4 focus=counter", start)


def dismiss():
    start = mark()
    key("f1")
    action("Back", start)
    wait("M4 focus=counter", start)


def snapshot(name):
    if name == "Buttons":
        time.sleep(.8)
        command("screendump", filename="/proof/Buttons.png", format="png")
    else:
        capture(name, 120, 700 if name=="Panel" else 1060, "ffffff")


for x, y, u, v in [(8, 700, 160, 700), (710, 700, 550, 700), (360, 1420, 360, 1210)]:
    start = mark()
    down(x, y)
    move(u, v)
    up()
    action("Home", start)
    cancelled(start)
    require(log()[start:].count("M2 back request") == int(y == 700), "back routing")
    resume()

for name, overlay, x, y, dest in [
    ("Recent", 2, 360, 1420, (360, 1210)),
    ("Panel", 3, 360, 12, (360, 180)),
    ("Context", 4, 360, 1050, None),
]:
    start = mark()
    down(x, y)
    if dest:
        move(*dest)
    if name == "Panel":
        up()
    action(name, start)
    if name != "Panel":
        up()
    wait(f"M2 desktop page=Home overlay={overlay}", start)
    cancelled(start)
    require(log()[start:].count("M2 action=") == 1, "double navigation")
    snapshot(name)
    dismiss()

for case in ("early", "late", "reverse"):
    start = mark()
    down(8, 700)
    wait("MT Counter down", start)
    if case == "early":
        send(*point(500, 720, 1))
    move(160, 700)
    if case == "late":
        wait("MT Counter cancel", start)
        send(*point(500, 720, 1))
    if case == "reverse":
        move(8, 700)
    else:
        up(1)
    up()
    time.sleep(.85)
    trace = log()[start:]
    require("M2 action" not in trace and "TAP " not in trace, trace[-500:])
    if case == "early":
        require(trace.count("MT Counter up") == 2 and "cancel" not in trace, trace[-500:])
    else:
        cancelled(start)

tap(360, 1050)
wait("M4 count=1 ")
key("f5")
wait("M2 action=Buttons buttons=true")
snapshot("Buttons")
start = mark()
down(8, 700)
move(160, 700)
up()
wait("MT Counter up", start)
require("M2 action" not in log()[start:], "gesture in button mode")
for control in (tap, click, lambda x, y: key(f"f{x//240+1}")):
    for x in (120, 360, 600):
        start = mark()
        control(x, 1400)
        if x == 600:
            action("Recent", start)
            dismiss()
        else:
            action("Home", start)
            require(log()[start:].count("M2 back request") == int(x == 120), "button route")
            resume()
start = mark()
tap(600, 1400)
action("Recent", start)
tap(360, 1300)
action("Panel", start)
tap(360, 700)
wait("M2 action=Buttons buttons=false", start)
dismiss()
# Reverse the route in one input batch before the first fade can finish.
start = mark()
command("input-send-event", events=[
    {"type": "key", "data": {"down": pressed, "key": {"type": "qcode", "data": code}}}
    for code in ("f3", "f1") for pressed in (True, False)])
action("Back", start)
require(log()[start:].count("M2 action=Recent") == 1, "interrupted route")
wait("M2 desktop page=Home overlay=0", start)
start = mark()
key("f9")
wait("M1 delayed client", start)
key("f1")
key("f1")
wait("M2 back timeout unresponsive", start)
action("Home", start)
resume()
time.sleep(3.3)
trace = log()[start:]
require(trace.count("M2 back request") == trace.count("M2 action=Home") == 1, trace[-500:])
start = mark()
key("esc")
wait("desktop focus=launcher", start)
print("M2 routes PASS")
key("f12")
