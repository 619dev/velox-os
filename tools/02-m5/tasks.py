"""Drive the real Counter in parallel with the guest's five isolated workers."""
from __main__ import key, tap, log, wait, capture, require
import time
import re

def step(event, token, seconds=18):
    start = len(log())
    if isinstance(event, tuple):
        tap(*event)
    else:
        key(event)
    wait(token, start, seconds)
    return start

def pid():
    return re.findall(r"M4 connected uid=61005 pid=(\d+)", log())[-1]

time.sleep(.7)
first = pid()
tap(360,1056)
capture("one",360,348,"005bb8",digit="15202b")
step("f2","desktop focus=launcher")
wait("T2 resume now",seconds=110)
start = step((114,1226),"M4 focus=counter")
capture("warm",360,348,"005bb8",digit="15202b")
require(first == pid(), "warm PID changed")
wait("T2 pressure ready",start,110)
step((585,138),"Draft frame turn=0 field=0 shown=true")
step("n","Draft batch active=true")
step("i","Draft batch active=true")
step("spc","Draft batch active=false")
step("end","Draft saved=true rev=1")
step((640,128),"M4 count=1")
start = step("f2","desktop focus=launcher")
wait("T2 pressure released",start,180)
time.sleep(.9)
start = step((114,1226),"Draft recovered rev=1")
wait("M4 focus=counter",start)
capture("cold",360,348,"475569",digit="ffffff")
require(first != pid(),"cold PID reused")
wait("T2 cold ready",start)
for fault in ("unsaved", "committed", "Back", "Thawing"):
    wait("T2 armed=" + fault, start)
    old = pid()
    if fault in ("unsaved","committed"):
        step((585,138),"Draft frame turn=0 field=0 shown=true")
        step("1","Draft batch active=false")
        start = step("pgup" if fault == "unsaved" else "pgdn","T2 fault="+fault)
    elif fault == "Back":
        start = step("f2","T2 fault=Back")
    else:
        start = step("f2","desktop focus=launcher")
        wait("phase=Frozen",start,18)
        start = step((114,1226),"T2 fault=Thawing")
    wait("T2 empty id=0",start)
    time.sleep(1.8)
    if fault=="committed":
        # Keep the existing three cold launches per minute budget.
        time.sleep(62)
    revision = 1 if fault == "unsaved" else 2
    start = step((114,1226),f"Draft recovered rev={revision}")
    wait("T2 recovered="+fault,start)
    wait("M4 focus=counter",start)
    require(old!=pid(),fault)
    time.sleep(.9)
wait("T2 final home",start)
step("f2","desktop focus=launcher")
wait("T2 PASS locked no-orphans",seconds=70)
print("PASS Counter warm cold restart")
