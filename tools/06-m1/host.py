"""Drive lock and unlock on the actual diagnostic desktop."""
from pathlib import Path
import socket
import time


def wait(token, offset=0):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        log = Path("serial.log").read_bytes()
        if token in log[offset:]:
            return len(log)
        if b"Traceback (most recent call last)" in log or b"Kernel panic" in log:
            break
        time.sleep(.25)
    raise RuntimeError(token)



with socket.socket(socket.AF_UNIX) as port:
    port.settimeout(15)
    for _ in range(150):
        if Path("events").exists():
            break
        time.sleep(.1)
    port.connect("events")
    wait(b"desktop page=Locked")
    from display import command, key

    pos = wait(b"M61 wait H")
    time.sleep(2)
    key("ret")
    pos = wait(b"desktop page=Home", pos)
    time.sleep(2)
    port.sendall(b"H")
    pos = wait(b"M61 wait L", pos)
    key("f10")
    wait(b"M6 presented plane=locked", pos)
    port.sendall(b"L")
    pos = wait(b"M61 wait U")
    time.sleep(2)
    key("ret")
    pos = wait(b"desktop page=Home", pos)
    port.sendall(b"U")
    wait(b"M61 wait R", pos)
    if b"desktop page=Locked" in Path("serial.log").read_bytes()[pos:]:
        raise RuntimeError("unexpected relock")
    port.sendall(b"R")
    wait(b"M61 complete", pos)
    command("system_powerdown")
