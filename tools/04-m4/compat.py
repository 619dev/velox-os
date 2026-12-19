import time
from driver import case,install,click,wait,log,key,capture,command
install(1)
if case=="layout":
    click(1028,"night=true",580)
p=click(1244,"V4 desktop open")
wait("V4 application frame",p,90)
wait("N6 test HAL React Start",p)
time.sleep(2)
if case=="layout":
    click(1280,"shown=true")
    time.sleep(2)
    capture("keyboard")
    click(136,"shown=false",528)
    time.sleep(2)
    p=click(266,"V5 native prompt device.request")
    capture("dark")
    key("f6")
    wait("turn=1",p)
    time.sleep(3)
    capture("landscape")
else:
    code="UNSUPPORTED" if case=="legacy" else "UNAVAILABLE"
    p=click(266,"V5 device.request "+code)
    wait("N6 test HAL React "+code,p)
    time.sleep(4)
    capture(case)
    assert log()[p:].count("V5 device.request")==1
    assert "V5 native prompt" not in log()[p:]
    assert "V5 decision OK" not in log()[p:]
    assert "V44 bus op=Subscribe" not in log()[p:]
print("PASS",case)
command("system_powerdown")
