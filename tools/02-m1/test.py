"""Drive the real QEMU input bus. Synthetic suite or recorded PJD110 gestures."""
from pathlib import Path
import os
import re
import time
from display import command, capture, key, click

def log():
    return Path("/work/serial.log").read_text(errors="replace")

def wait(token, start=0, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if token in log()[start:]:
            return
        time.sleep(.04)
    raise TimeoutError(token)

def event(kind, slot, axis="x", value=0):
    return {"type":"mtt", "data":{"type":kind, "slot":slot,
            "tracking-id":101+slot if kind != "end" else -1, "axis":axis, "value":value}}

def point(x,y,slot=0,kind="begin"):
    return [event(kind,slot),event("data",slot,"x",round(x*32767/719)),
            event("data",slot,"y",round(y*32767/1439))]

def send(*events):
    command("input-send-event",events=list(events))
    time.sleep(.035)

def down(x,y):
    send(*point(x,y))

def up(slot=0):
    send(event("end",slot))

def tap(x,y):
    down(x,y)
    up()

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

rev = 1

def rotate(app):
    global rev
    rev += 1
    key("f6")
    wait(f"M1 ready rev={rev} app={str(app).lower()}")

def coords(turn, x, y):
    return [(x,y),(y,719-x),(719-x,1439-y),(1439-y,x)][turn]

def before_press():
    start = len(log())
    down(360,1056)
    wait("MT Counter down",start)
    return start

def check_cancel(start, alive=True):
    wait("M1 cancel", start)
    if alive:
        wait("MT Counter cancel",start)
    trace = log()[start:]
    require("TAP " not in trace and "MT Desktop " not in trace, trace[-600:])

wait("M1 attached")
wait("M1 driver ready")
if os.environ.get("M1_CASE") == "shell":
    import runpy
    runpy.run_path("/src/tools/02-m3/shell.py")
    raise SystemExit
begin = time.monotonic()
if os.environ.get("M1_CASE") == "multi":
    # Hold the unlock contact through the pressed-state repaint.
    down(360,1260)
    time.sleep(.9)
    up()
else:
    tap(360,1260)
if os.environ.get("M1_CASE") in ("multi","privacy","journey"):
    import runpy
    runpy.run_path("/src/tools/02-m6/drive.py")
    raise SystemExit
capture("home",360,1170,"ffffff")
tap(114,1226)
capture("zero",360,348,"475569",digit="ffffff")
if os.environ.get("M1_CASE") == "tasks":
    import runpy
    runpy.run_path("/src/tools/02-m5/tasks.py")
    raise SystemExit
if os.environ.get("M1_CASE") == "draft":
    import runpy
    runpy.run_path("/src/tools/02-m4/draft.py")
    raise SystemExit
if os.environ.get("M1_CASE") == "navigation":
    import runpy
    runpy.run_path("/src/tools/02-m2/navigation.py")
    raise SystemExit
if os.environ.get("M1_CASE") == "pjd110":
    import sys
    sys.path.insert(0, "/src/tools/02-m1")
    from replay import run
    run(event, point, send, rotate, log, wait)
    key("esc")
    wait("desktop focus=launcher")
    key("f12")
    sys.exit(0)

start = len(log())
for i in range(100):
    tap(360,1056)
wait("M4 count=100 ",start,30)
trace = log()[start:]
require(trace.count("TAP Counter 0")==100 and trace.count("MT Counter up")==100, "tap count")
print("PASS taps=100 actions=100")
worst = 0
for turn in range(4):
    start = len(log())
    points = [(x,y) for x in (0,360,719) for y in (0,720,1439)]
    for x,y in points:
        down(x,y)
        send(*point(240,320,1))
        up(1)
        up()
    for _ in range(150):
        trace = log()[start:]
        if trace.count("MT Counter up 0") == 9:
            break
        time.sleep(.05)
    actual = re.findall(r"MT Counter down 0 ([\d.]+) ([\d.]+)",trace)
    require(len(actual)==9 and "TAP" not in trace, (turn,actual))
    for (x,y),(u,v) in zip(points,actual):
        a,b = coords(turn,x,y)
        worst = max(worst,abs(a/2-float(u)),abs(b/2-float(v)))
    require(worst<=1,worst)
    command("screendump",filename=f"/proof/counter-{turn}.png",format="png")
    print("PASS turn",turn,"points",len(actual),"max_error",worst)
    rotate(True)

start=len(log())
key("f9")
wait("M1 delayed client",start)
key("f6")
rev+=1
wait("M1 layout timed out",start)
command("screendump",filename="/work/shield.ppm")
frame=Path("/work/shield.ppm").read_bytes()[-720*1440*3:]
require(frame==bytes.fromhex("0f1419")*(720*1440),"shield")
tap(420,1080)
wait(f"M1 ready rev={rev} app=true")
require("MT Counter down" not in log()[start:],"input during layout")
for _ in range(3):
    rotate(True)
print("PASS stalled layout protected")
start = len(log())
for i in range(10):
    send(*point(120,1000),*point(600,1200,1))
    send(*point(160,1100,1,"update"))
    send(*point(560,1100,0,"update"))
    up()
    up(1)
wait("MT Counter up 1",start)
time.sleep(.6)
trace = log()[start:]
seq = re.findall(r"MT Counter (down|move|up) (\d)",trace)
require(seq==[("down","0"),("down","1"),("move","1"),("move","0"),("up","0"),("up","1")]*10 and "TAP " not in trace, seq)
print("PASS crossing=10 reused_slots=10")

for i in range(10):
    start = before_press()
    rotate(True)
    up()
    check_cancel(start)
for i in range(2):
    rotate(True)
print("PASS rotation_cancel=10")

for i in range(10):
    start = before_press()
    key("f7")
    wait("M1 desync",start)
    up()
    check_cancel(start)
print("PASS syn_dropped=10")

for i in range(10):
    start = before_press()
    key("f8")
    wait("M1 detached",start)
    wait("M1 rebound",start)
    wait("M1 attached",start)
    up()
    check_cancel(start)
print("PASS driver_rebind=10")

for i in range(10):
    start = before_press()
    key("esc")
    wait("desktop focus=launcher",start)
    up()
    check_cancel(start,False)
    if i in (2,5,8):
        print("Respecting 60 s session launch budget",i+1)
        time.sleep(63)
    if i!=9:
        key("ret")
        wait("M4 count=0 ",start)
        wait("M4 focus=counter",start)
print("PASS window_exit=10")

for mode in ("keyboard","pointer"):
    if mode=="pointer":
        time.sleep(63)
    start = time.monotonic()
    def act(code,x,y):
        if mode=="keyboard":
            key(code)
        else:
            click(x,y)
    act("esc",606,1226)
    capture(mode+"-lock",175,1250,"005bb8")
    act("ret",360,1268)
    capture(mode+"-home",360,1170,"ffffff")
    for i in range(2):
        act("ret",114,1226)
        capture(f"{mode}-zero{i}",360,348,"475569",digit="ffffff")
        act("ret",360,1050)
        capture(f"{mode}-one{i}",360,348,"005bb8",digit="15202b")
        act("esc",360,1200)
        capture(f"{mode}-back{i}",114,1165,"005bb8")
    elapsed=time.monotonic()-start
    require(elapsed<60,mode)
    print("PASS",mode,"seconds",round(elapsed,3))
require(log().count("TAP Counter")==100 and log().count("TAP Desktop")==2,"duplicate")
print("PASS total",round(time.monotonic()-begin,3))
key("f12")
