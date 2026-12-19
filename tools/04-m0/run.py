"""Check Notes text persistence across two separate QEMU processes."""
import time
from driver import case, capture, click, command, compose, install, key, launch, log, wait

if case == "write":
    install(1)
pos = launch()
wait('V4 verified installed id="org.example.notes" version=1', pos)
wait("V5 storage.get OK", pos)
if case == "write":
    click(276, "V4 input delivered", 560)
    time.sleep(1.5)
    click(590, "N6 input focused")
    time.sleep(1)
    compose()
else:
    click(590, "N6 input focused")
    wait("utf16=2", pos)
time.sleep(2)
capture(case)
pos = len(log())
key("end")
wait("T2 empty id=3", pos)
command("system_powerdown")
