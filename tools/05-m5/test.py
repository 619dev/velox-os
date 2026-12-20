"""QMP-only interaction with installed Chromium apps and native permission UI."""
import os,time
from driver import key,wait,command,log,click,install,capture

def camera_frame(name):
    # QEMU P6 scanout, sample the middle of each vivid bar below the OSD.
    path=os.environ["VELOX_PROOF"]+"/bars.ppm"
    for _ in range(8):
        time.sleep(.5)
        command("screendump",filename=path,format="ppm")
        with open(path,"rb") as f:
            assert f.readline().strip()==b"P6"
            assert f.readline().split()==[b"720",b"1440"]
            assert f.readline().strip()==b"255"
            pixels=f.read()
        os.unlink(path)
        bars=[pixels[i:i+3] for i in [3*(720*500+x) for x in range(80,720,80)]]
        if len(set(bars))==8 and all(max(c)-min(c)>100 for c in bars[1:7]):
            print("scanout",name,"8 bars")
            capture(name)
            return
    raise RuntimeError("missing vivid bars "+repr(bars))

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
    wait("N6 test Media "+app+" Start",p)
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

ops=[("audio.play","Audio"),("network.observe","Link"),("network.get","HTTPS"),("camera.capture","JPEG")]
def freeze(resume=True):
    q=step("f2","W1 present home")
    wait("W1 group frozen=true",q)
    if resume:
        q=step("f12","M6 foreground slot=3")
        wait("W1 group frozen=false",q)
        wait("W1 present 3",q)
        time.sleep(2)
def suite(app,negative=False,hold=False):
    for op,result in ops:
        if negative:
            for y,code in [(1152,"DENIED"),(1272,"CANCELLED")]:
                click(266,"V5 native prompt "+op)
                p=click(y,"V5 decision "+code)
                wait("N6 test Media "+app+" "+code,p)
            p=click(266,"V5 native prompt "+op)
            freeze()
            assert "V5 decision OK" not in log()[p:]
            print("lost before confirmation",op)
        click(380 if hold else 266,"V5 native prompt "+op)
        if not hold: capture(app+result)
        p=click(1032,"V5 decision OK")
        if result=="JPEG":
            wait("M55 panel camera.live",p)
            time.sleep(1)
            if not hold: camera_frame(app+"Preview")
            click(1032,"M55 panel camera.review")
            if not hold: camera_frame(app+"Review")
            p=click(1032,"V5 decision OK")
        wait("N6 test Media "+app+(" Held " if hold else " ")+result,p)
        time.sleep(.6)
    capture(app+("Held" if hold else "Done"))
install(1)
start("React")
for op,_ in ops:
    p=click(266,"V5 "+op+" NOT_DECLARED")
    assert "V5 native prompt" not in log()[p:]
    time.sleep(1)
close()
upgrade(452)
start("React")
suite("React",negative=True)
suite("React",hold=True)
p=click(136,"V5 cancelSession OK")
wait("N6 test Media React Revoked",p)
close()
upgrade(332)
switch()
start("Vue")
suite("Vue")
close()
switch()
start("React")
suite("React",hold=True)
q=len(log())
freeze()
wait("N6 test Media React Revoked",q)
suite("React",hold=True)
q=len(log())
freeze(False)
time.sleep(1)
for _ in range(3):
    q=step("f11","T2 trim=")
    if "victim=3" in log()[q:]:break
assert "victim=3" in log()[q:]
start("React")
suite("React",hold=True)
p=step("f10","M6 shield requested")
wait("M6 presented plane=locked",p)
capture("locked")
step("ret","desktop page=Home")
panel()
click(1052,"action=28")
click(1292,"V4 desktop remove Removed")
click(1172,"action=28")
click(1292,"V4 desktop remove Removed")
print("M55 PASS",os.environ["ROUND"])
command("system_powerdown")
