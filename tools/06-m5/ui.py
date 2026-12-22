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
if os.getenv("M12") == "readback" and os.environ["EVENT"] not in ("rollback", "rescue"):
    for event in ("W1 browser closed cleanly", "M4 closed pid=", "desktop focus=launcher", "desktop page=Home"):
        wait(event, p)
else:
    wait("W1 present home", p)
command("system_powerdown")
