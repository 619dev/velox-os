"""Two installed signed applications, alternating via the desktop App panel."""
import time
from driver import install,launch,click,log,wait,capture
from __main__ import step,close

def status(token,pos):
    end=time.monotonic()+60
    while time.monotonic()<end:
        section=log()[pos:]
        if token in section:
            print(token)
            return
        for line in section.splitlines():
            if "N6 test PAIR" in line and "FAIL" in line:
                raise RuntimeError(line)
        time.sleep(.1)
    raise RuntimeError(token)

def exercise():
    install(1)
    click(1244,"V4 desktop status",136)
    click(812,"action=23")
    click(692,"V4 desktop preview")
    p=click(1292,"V4 desktop confirm Installed",timeout=110)
    assert "V4 trial verified" in log()[p:]
    capture("both")
    click(332,"action=0")
    for turn in range(21):
        app="AB"[turn%2]
        n=turn//2+1
        if turn:
            click(1244,"V4 desktop status",136)
            q=click(1292,"action=30")
            wait("V4 desktop status",q)
            click(332,"action=0")
        p=launch()
        name="org.example.notes"+("vue" if app=="B" else "")
        wait(f'V4 verified installed id="{name}"',p)
        status(f"N6 test PAIR {app} READY {n}",p)
        click(266,"V5 native prompt camera.capture")
        p=click(1032,"V5 decision OK")
        status(f"N6 test PAIR {app} SAVED {n}",p)
        wait("PAIR directory epoch foreign-blob restart PASS" if turn else "PAIR seed restart PASS",p)
        p=click(266,"V4 input delivered")
        status(f"N6 test PAIR {app} PASS {n}",p)
        close()
        print("PASS installed",turn,app,n)
