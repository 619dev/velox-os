"""Single-modality actions. Harness keys outside measured rounds only."""
from __main__ import click
import json

mode = os.environ["M7_PATH"]
if mode in ("buttons","pointer"):
    step("f5","M2 action=Buttons buttons=true")
    time.sleep(1)

def act(action, token):
    pos = {"counter":(135,1020),"list":(565,1020),"count":(360,1050),
           "home":(360,1400),"recent":(600,1400),"close":(630,365),
           "resume":(300,605)}
    codes = {"counter":"f8","list":"f9","count":"ret","home":"f2",
             "recent":"f3","close":"ret","resume":"f8"}
    start = len(log())
    if mode=="keyboard":
        if action=="close":
            key("tab")
            key("tab")
        key(codes[action])
    elif mode=="gesture" and action in ("home","recent"):
        down(360,1420)
        send(*point(360,1210,0,"update"))
        if action=="recent":
            wait("M2 action=Recent",start)
        up()
    else:
        (click if mode=="pointer" else tap)(*pos[action])
    wait(token,start,15)
    if action in ("counter","list","resume"):
        foreground(2 if action=="list" else 1,start)
    time.sleep(.75)
    return start

if mode=="timing":
    start=step("f8","M6 select slot=1")
    foreground(1,start)
    for i in range(30):
        row={}
        for kind,code,slot in [("switch","f9",2),("thaw","f8",1)]:
            start=len(log())
            before=time.monotonic()
            key(code)
            foreground(slot,start)
            wait(f"M6 presented plane=app slot={slot}",start)
            row[kind]=time.monotonic()-before
            if slot==2:
                wait("phase=Frozen",start,16)
            else:
                require("phase=Thawing" in log()[start:],"not thawed")
                step("ret",f"M4 count={i+1} pid=")
        print("M7 timing",json.dumps(row))
else:
    for i in range(10):
        begin=len(log())
        act("counter","M6 select slot=1")
        act("count","M4 count=1 pid=")
        act("home","M2 action=Home")
        act("list","M6 select slot=2")
        # A card refresh deliberately cancels any contact spanning the update.
        wait("phase=Frozen",begin,16)
        act("recent","M2 desktop page=Home overlay=2")
        act("resume","M6 select slot=1")
        act("count","M4 count=2 pid=")
        home=act("home","M2 action=Home")
        if mode=="pointer":
            # Wait for both card states to settle before the long pointer click.
            wait("phase=Frozen",home,16)
            time.sleep(1)
        act("recent","M2 desktop page=Home overlay=2")
        act("close","T2 empty id=1")
        act("close","T2 empty id=2")
        act("home","M2 action=Home")
        act("counter","M6 select slot=1")
        act("count","M4 count=1 pid=")
        act("home","M2 action=Home")
        act("recent","M2 desktop page=Home overlay=2")
        act("close","T2 empty id=1")
        act("home","M2 action=Home")
        trace=log()[begin:]
        require(trace.count("T2 launch id=1")==2 and trace.count("reason=close")==3,"instances")
        print("M7 path", mode,i+1)
    snap(mode)
finish()
