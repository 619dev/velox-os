from pathlib import Path
import os,time
while not Path(os.environ["VELOX_QMP"]).exists():
    time.sleep(.1)
from display import command,key,capture
log=Path("/proof/serial.log")
def wait(token,pos):
    for _ in range(150):
        if token in log.read_text(errors="replace")[pos:]:
            print(token)
            time.sleep(.9)
            return
        time.sleep(.1)
    shot("failed")
    raise RuntimeError(token)
def shot(name):
    command("screendump",filename="/proof/"+name+".png",format="png")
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


def tap(x,y,event):
    pos=len(log.read_text(errors="replace"))
    down(x,y)
    up()
    wait("M54 UI "+event,pos)
key("ret")
wait("desktop page=Home",0)
shot("home")
tap(580,1020,"permission")
shot("permission")
tap(160,1280,"closed")
tap(580,1020,"permission")
tap(520,1280,"live Vivid 0")
capture("indicator",510,44,"008860")
time.sleep(12)
shot("preview")
tap(580,1280,"live Vivid 1")
shot("rotated")
tap(360,1280,"review")
capture("review",510,44,"ffffff")
tap(360,1280,"live Vivid 1")
tap(360,1280,"review")
tap(580,1280,"saved")
shot("saved")
tap(580,1020,"permission")
tap(520,1280,"live Vivid 0")
tap(130,1280,"closed")
for k in range(10):
    tap(580,1020,"permission")
    tap(520,1280,"live Vivid 0")
    pos=len(log.read_text(errors="replace"))
    key("f10")
    wait("desktop page=Locked",pos)
    if k==0: shot("shield")
    key("ret")
    wait("desktop page=Home",pos)
    print("PASS lock",k+1)
command("system_powerdown")
