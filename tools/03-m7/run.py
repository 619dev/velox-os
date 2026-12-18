"""Only QMP and the guest serial console, no access to the guest browser."""
import os,re,time
from pathlib import Path
from driver import case,key,wait,command,log,click,install,launch,compose,capture

n=int(os.environ["ROUND"])

def step(k,token,timeout=40):
    p=len(log())
    key(k)
    wait(token,p,timeout)
    return p

def close():
    p=step("end","T2 empty id=3")
    wait("W1 present home",p)

def cycle():
    p=step("f8","M6 foreground slot=1")
    wait("W1 present 1",p)
    wait("W1 group frozen=true",p)
    q=step("f12","M6 foreground slot=3")
    wait("W1 group frozen=false",q)
    wait("W1 present 3",q)
    time.sleep(1)
    q=step("f2","W1 present home")
    wait("W1 group frozen=true",q)
    for _ in range(3):
        q=step("f11","T2 trim=")
        if "victim=3" in log()[q:]:break
    assert "victim=3" in log()[q:]
    assert re.search(r"T2 empty id=3 epoch=\d+ reason=pressure",log()[q:])
    p=launch()
    wait("V5 storage.get OK",p)
    click(1144,"V5 files.read OK",355)
    capture("recovered")
    assert len(set(re.findall(r"W2 handshake epoch=(\d+)",log())))>=2
    close()

def journey():
    if n==1:install(1)
    p=launch()
    wait("V5 storage.get OK",p)
    if n>1:
        click(1144,"V5 files.read OK",355)
        time.sleep(2)
        click(520,"V4 input delivered",590)
        time.sleep(1)
        click(276,"V4 input delivered",95)
        time.sleep(1)
    if n==11 and case=="journey":
        close()
        return
    click(276,"V4 input delivered",560)
    time.sleep(1.5)
    if case=="live":
        from phone import interact
        interact(n)
    else:
        click(590,"N6 input focused")
        time.sleep(1)
        compose()
        click(1144,"V5 native prompt camera.capture",120)
        p=click(1032,"V5 decision OK")
        wait("V5 storage.commit OK",p)
        wait("V5 files.release OK",p)
    time.sleep(1)
    cycle()

if case=="pair":
    from dual import exercise
    exercise()
elif case=="cold":
    from display import capture as pixel_check
    pixel_check("desktop",175,1250,"ffffff")
    assert "installed=false dev=false" in log()
elif case in ("journey","live"):
    journey()
else:
    from stress import run
    run(case)
print("PASS",case,n)
command("system_powerdown")
