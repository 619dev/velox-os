"""Same guest: Notes v1, native counter and signed React Motion v2."""

import time
from driver import key, wait, click, log, install, launch, compose
from stress import shield, switch
from __main__ import close


def grant():
    click(266, "V5 native prompt device.request")
    p = click(1032, "V5 decision OK")
    wait("N6 test HAL React Diagnostic", p, 45)
    assert "V5 sensors.drain OK" in log()[p:]


def select_other():
    click(1244, "V4 desktop status", 136)
    q = click(1292, "action=30")
    wait("V4 desktop status", q)
    click(332, "action=0")


def read_note():
    p = launch()
    wait('V4 verified installed id="org.example.notes"', p)
    wait("V5 storage.get OK", p)
    click(1144, "V5 files.read OK", 355)
    close()
    print("READBACK")


install(1)
p = launch()
wait("V5 storage.get OK", p)
click(276, "V4 input delivered", 560)
time.sleep(1.5)
click(590, "N6 input focused")
time.sleep(1)
compose()
click(1144, "V5 native prompt camera.capture", 120)
p = click(1032, "V5 decision OK")
wait("V5 storage.commit OK", p)
wait("V5 files.release OK", p)
close()
click(1244, "V4 desktop status", 136)
click(812, "action=23")
click(692, "V4 desktop preview")
click(1292, "V4 desktop confirm Installed", timeout=120)
click(332, "action=0")
for i in range(20):
    p = click(1244, "V4 desktop open")
    wait("N6 test HAL React Start", p, 90)
    time.sleep(1)
    grant()
    q = click(136, "V5 cancelSession OK")
    wait("N6 test HAL React Revoked", q)
    assert "V5 sensors.drain EXPIRED" in log()[q:]
    grant()
    if i % 5 == 0:
        q = switch(1)
        wait("W1 group frozen=true", q)
        switch(3)
        time.sleep(2)
        grant()
    q = len(log())
    key("f10")
    shield(q)
    for name in ("battery", "sensor"):
        wait("V42 event=release service=" + name + " leases=0", q)
    wait("T2 empty id=3", q)
    print("REVOKE LOCK", i + 1)
    if (i + 1) % 5 == 0:
        select_other()
        read_note()
        select_other()
