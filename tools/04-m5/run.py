from driver import install, click, wait, command
import time
from pathlib import Path

install(1)
p = click(1244, "V4 desktop open")
wait("N6 test HAL React Start", p, 100)
print("ready")
control = Path("/proof/control")
while True:
    if not control.exists():
        time.sleep(0.1)
        continue
    op = control.read_text().strip()
    control.unlink()
    try:
        if op == "deny":
            click(266, "V5 native prompt device.request", timeout=12)
            click(1152, "V5 decision DENIED", timeout=12)
        if op == "allow":
            click(266, "V5 native prompt device.request", timeout=12)
            click(1032, "V5 decision OK", timeout=12)
        if op == "revoke":
            click(136, "V5 cancelSession OK", timeout=10)
        if op == "stop":
            command("system_powerdown")
            break
    except RuntimeError as e:
        print(e)
