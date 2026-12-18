"""Exercise the guest using only the emulated seat and QMP."""
from __main__ import command, key, log, tap, wait, require, down, point, send, up, capture
import os
import time
import re
import runpy

def step(event, token, seconds=22):
    start = len(log())
    if isinstance(event, tuple):
        tap(*event)
    else:
        key(event)
    wait(token, start, seconds)
    return start

def foreground(slot, start):
    wait(f"M6 foreground slot={slot} ", start, 22)
    wait("M4 focus=counter", start, 22)
    wait("app=true", start, 22)
    hits = re.findall(r"M6 foreground slot=(\d+)", log()[start:])
    require(hits == [str(slot)], (slot, hits))

def snap(name):
    time.sleep(.65)
    command("screendump", filename=f"/proof/{name}.png", format="png")

def chord(*codes):
    command("input-send-event",events=[
        {"type":"key","data":{"down":pressed,"key":{"type":"qcode","data":code}}}
        for code in codes for pressed in (True,False)])

def swipe(x,y,end):
    down(x,y)
    for k in range(1,5):
        send(*point(x,round(y+(end-y)*k/4),0,"update"))
    up()

def finish():
    step("f10","Shell frame Locked")
    time.sleep(1)
    step("ret","Shell frame Velox")
    time.sleep(1)
    key("f12")

wait("Shell frame Velox",seconds=18)
snap("home")
if os.environ.get("M7_PATH")=="faults":
    runpy.run_path("/src/tools/02-m7/faults.py",init_globals=globals())
    raise SystemExit
if os.environ.get("M7_PATH"):
    runpy.run_path("/src/tools/02-m7/paths.py",init_globals=globals())
    raise SystemExit
if os.environ["M1_CASE"]=="journey":
    runpy.run_path("/src/tools/02-m6/journey.py",init_globals=globals())
    raise SystemExit
if os.environ["M1_CASE"]=="privacy":
    runpy.run_path("/src/tools/02-m6/privacy.py",init_globals=globals())
    raise SystemExit
start=step((135,1020),"M6 select slot=1")
foreground(1,start)
step("ret","M4 count=1")
snap("counter")
start=step("f7","M6 select slot=0")
foreground(0,start)
wait("shown=true",start)
step("n","Draft batch active=true")
step("i","Draft batch active=true")
step("spc","Draft batch active=false")
step("end","Draft saved=true rev=1")
snap("draft")
start=step("f9","M6 select slot=2")
foreground(2,start)
start=len(log())
swipe(360,820,445)
wait("M6 list offset=4",start)
snap("list")
step("f3","M6 cards")
snap("recent")
start=step((320,610),"M6 select slot=0")
foreground(0,start)
print("M6 samples PASS")
for i in range(100):
    slot=(i+1)%3
    start=len(log())
    if i%5==0:
        chord("f"+str(7+(slot+1)%3),"f"+str(7+slot))
        wait("replaced=true",start)
    else:
        key("f"+str(7+slot))
    foreground(slot,start)
    print("M6 switch",i+1,slot)
runpy.run_path("/src/tools/02-m6/cross.py",init_globals=globals())
finish()
