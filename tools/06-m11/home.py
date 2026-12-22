"""Use the ordinary desktop focus and page signals, independent of compositor test logs."""
import time
from driver import launch, wait, click, key, command, log

p = launch()
wait("V5 storage.get OK", p)
click(1144, "V5 files.read OK", 355)
time.sleep(2)
p = len(log())
key("end")
for event in ("W1 browser closed cleanly", "M4 closed pid=", "T2 empty id=3",
              "desktop focus=launcher", "desktop page=Home"):
    wait(event, p)
command("system_powerdown")
