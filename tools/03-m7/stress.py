"""QMP regression cases for installed applications. Times are monotonic host seconds."""
import time
from driver import command,install,launch,log,wait,key,click,tap,compose
from display import capture
from __main__ import step,close

def chord(*codes):
    command("input-send-event",events=[
        {"type":"key","data":{"down":pressed,"key":{"type":"qcode","data":code}}}
        for code in codes for pressed in (True,False)])

def switch(slot,overlap=False):
    pos=len(log())
    start=time.monotonic()
    target="f12" if slot==3 else "f8"
    if overlap:
        chord("f9",target)
        wait("replaced=true",pos)
    else:key(target)
    wait(f"M6 foreground slot={slot}",pos)
    wait(f"W1 present {slot}",pos)
    print("switch",slot,overlap,round(time.monotonic()-start,3))
    time.sleep(.4)
    return pos

def mixed():
    install(1)
    launch()
    for i in range(50):
        switch(1,i%5==0)
        step("ret","M4 count=")
        switch(3,i%5==0)
        print("PAIR",i+1)
    close()

def shield(pos):
    wait("M6 shield requested",pos)
    wait("M6 presented plane=locked",pos)
    tap(360,550)
    key("a")
    time.sleep(.6)
    part=log()[pos:].split("M6 shield requested",1)[1]
    for token in ("plane=app","M6 preview","M6 foreground","V4 input delivered","TAP Counter","V5 decision OK"):
        assert token not in part,token
    capture("shield",175,1250,"005bb8")
    step("ret","desktop page=Home")
    time.sleep(1)

def permission():
    install(1)
    launch()
    click(276,"V4 input delivered",560)
    time.sleep(1)
    click(590,"N6 input focused")
    time.sleep(1)
    compose()
    for i in range(10):
        p=click(1144,"V5 native prompt camera.capture",120)
        click(1152,"V5 decision DENIED")
        click(1144,"V5 native prompt camera.capture",120)
        step("f2","W1 present home")
        switch(3)
        time.sleep(1)
        click(1144,"V5 native prompt camera.capture",120)
        q=len(log())
        key("f10")
        shield(q)
        assert "V5 decision OK" not in log()[p:]
        launch()
        print("PERMISSION",i+1)
    close()

def locks():
    for i in range(10):
        p=len(log())
        chord("f8","f7","f10")
        wait("replaced=true",p)
        shield(p)
        p=step("f7","M6 foreground slot=0")
        step("f2","W1 present home")
        wait("phase=Frozen",p)
        p=step("f7","phase=Thawing")
        key("f10")
        shield(p)
        print("LOCK",i+1)

def run(case):
    {"revoke":revoke,"absent":absent,"perf":perf,"mixed":mixed,"permission":permission,"locks":locks}[case]()

def perf():
    from __main__ import n
    if n==1:
        install(7)
        p=launch()
        wait("N6 test SUITE 0 1 100 48 PASS",p,300)
        close()
        return
    if n==2:
        install(3,True)
        launch()
        click(540,"V5 storage.get OK")
        time.sleep(2)
        click(590,"N6 input focused")
        time.sleep(2)
        close()
    for kind in ("cold","resume"):
        time.sleep(1)
        p=len(log())
        start=time.monotonic()
        if kind=="cold":
            tap(360,1244)
            wait("V4 application frame",p,70)
            wait("V5 storage.get OK",p)
        else:
            key("f12")
            wait("W1 group frozen=false",p)
            wait("W1 present 3",p)
        click(590,"N6 input focused")
        print("MEASURE",n-1,kind,time.monotonic()-start)
        time.sleep(1)
        if kind=="cold":
            pos=switch(1)
            wait("W1 group frozen=true",pos)
    close()

def absent():
    from driver import shot
    install(1)
    launch()
    click(276,"V4 input delivered",560)
    time.sleep(2)
    shot("before")
    p=len(log())
    for i in range(10):
        click(1144,"V4 input delivered",120)
        time.sleep(2)
        shot("absent"+str(i))
        assert not any(s in log()[p:] for s in (
            "V5 native prompt","V5 decision OK","V5 storage.commit OK","V5 files.release OK"))
    step("end","T2 empty id=3")

def revoke():
    install(1)
    p=launch()
    wait("N6 test CUT READY",p)
    for i in range(1,11):
        click(266,"V5 native prompt camera.capture")
        p=click(1032,"V5 decision EXPIRED")
        wait("V4 revoke OK",p)
        wait(f"CUT revoked {i}",p)
        wait(f"N6 test CUT REVOKED {i}",p)
        assert "V5 decision OK" not in log() and "V5 files.read OK" not in log()
        print("PASS revoke during capture",i)
    click(266,"V5 native prompt camera.capture")
    p=click(1032,"V5 decision OK")
    wait("N6 test CUT RECOVERED",p)
    wait("V5 files.release OK",p)
    close()
