"""Drive only QMP input. Read guest evidence, not browser automation endpoints."""

import os
import re
import time
from pathlib import Path

while not Path(os.environ["VELOX_QMP"]).exists():
    time.sleep(0.1)
from display import key, command  # noqa: E402 (opens the QMP socket)


def log():
    return Path("/work/serial.log").read_text(errors="replace")


def wait(token, start, timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        s = log()[start:].rpartition("\n")[0]
        if token in s:
            print(token, round(time.monotonic(), 3))
            return s
        time.sleep(0.08)
    raise RuntimeError(token)


def step(k, token):
    pos = len(log())
    key(k)
    wait(token, pos)
    return pos


step("ret", "desktop page=Home")
time.sleep(1)
start = step("f12", "M6 foreground slot=3")
wait("W1 present 3", start)
for i in range(1, 21):
    wait(f"W2 PASS round={i} ", start, 60)
time.sleep(1)
pos = step("f6", "W2 event windowChanged")
wait("W2 delivered seq=", pos)
time.sleep(1)
pos = step("f8", "M6 foreground slot=1")
wait("W2 event visibilityChanged", pos)
wait("W2 delivered seq=", pos)
wait("W1 group frozen=true", pos)
pos = step("f12", "W1 group frozen=false")
wait("W2 event visibilityChanged", pos)
wait("W2 delivered seq=", pos)
wait("W1 present 3", pos)
time.sleep(1)
pos = step("end", "T2 empty id=3")
wait("reason=closed", pos)
wait("W1 present home", pos)
s = log()[start:]
assert s.count("W2 handshake") == 41 and s.count("W1 verified top-level") == 21
assert s.count("W2 PASS round=") == 20 and "W2 FAIL" not in s
assert not re.search(
    "layout timed out|W1 engine failure|M5 revoke focus|reason=ui-timeout", s
)
assert s.count("W2 revoked") == 20
assert "W2 ordinary child external worker denied PASS" in s
assert "W2 Rust vectors limits contracts PASS" in s
print("PASS bridge")
command("system_powerdown")
