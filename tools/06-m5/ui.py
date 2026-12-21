import os
from driver import launch, wait, click, key, command, log
import time

p = launch()
wait("V5 storage.get OK", p)
click(1144, "V5 files.read OK", 355)
time.sleep(2)
if os.environ["EVENT"] == "read-cut":
    raise SystemExit(0)
p = len(log())
key("end")
wait("T2 empty id=3", p)
wait("W1 present home", p)
command("system_powerdown")
