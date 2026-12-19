"""QMP-only interaction with installed Chromium apps and native permission UI."""
import os,time
from driver import key,wait,command,log,click,install,capture

def step(k,token):
    p=len(log())
    key(k)
    wait(token,p)
    return p

def close():
    p=step("end","T2 empty id=3")
    wait("W1 present home",p)

def start(app):
    p=click(1244,"V4 desktop open")
    wait("V4 application frame",p,90)
    wait("N6 test HAL "+app+" Start",p)
    time.sleep(1)

def panel():
    click(1244,"V4 desktop status",136)

def upgrade(back):
    panel()
    click(812,"action=23")
    click(692,"V4 desktop preview")
    p=click(1292,"V4 desktop confirm Installed",timeout=120)
    assert "V4 trial verified" in log()[p:]
    click(back,"action=0")

def switch():
    panel()
    q=click(1292,"action=30")
    wait("V4 desktop status",q)
    click(332,"action=0")

def request():
    return click(266,"V5 native prompt device.request")

def allow(app):
    request()
    p=click(1032,"V5 decision OK")
    wait("N6 test HAL "+app+" Diagnostic",p)
    assert "V5 sensors.drain OK" in log()[p:]

def cancel(app):
    p=click(266,"V5 sensors.cancel OK")
    wait("N6 test HAL "+app+" Cancelled",p)
    assert log()[p:].count("V5 sensors.cancel OK")==2

install(1)
start("React")
p=click(266,"V5 device.request NOT_DECLARED")
assert "V5 native prompt" not in log()[p:]
close()
upgrade(452)
start("React")
request()
capture("grant")
click(1152,"V5 decision DENIED")
p=request()
q=step("f2","W1 present home")
wait("W1 group frozen=true",q)
assert "V5 decision OK" not in log()[p:]
q=step("f12","M6 foreground slot=3")
wait("W1 group frozen=false",q)
wait("W1 present 3",q)
time.sleep(2)
allow("React")
capture("react")
p=click(136,"V5 cancelSession OK")
wait("N6 test HAL React Revoked",p)
allow("React")
cancel("React")
close()
upgrade(332)
switch()
start("Vue")
allow("Vue")
capture("vue")
cancel("Vue")
close()
switch()
start("React")
allow("React")
q=step("f2","W1 present home")
wait("W1 group frozen=true",q)
q=step("f12","M6 foreground slot=3")
wait("W1 group frozen=false",q)
wait("W1 present 3",q)
time.sleep(2)
allow("React")
q=step("f2","W1 present home")
wait("W1 group frozen=true",q)
for _ in range(3):
    p=step("f11","T2 trim=")
    if "victim=3" in log()[p:]:break
assert "victim=3" in log()[p:]
start("React")
allow("React")
p=step("f10","M6 shield requested")
wait("M6 presented plane=locked",p)
capture("locked")
step("ret","desktop page=Home")
panel()
click(1052,"action=28")
click(1292,"V4 desktop remove Removed")
click(1172,"action=28")
click(1292,"V4 desktop remove Removed")
print("HAL UI PASS",os.environ["ROUND"])
command("system_powerdown")
