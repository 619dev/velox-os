"""Fail-closed tests in a fresh guest using only synthetic frames."""

import socket
import sys
import time
from pathlib import Path

root = Path("out/04m5") / sys.argv[1]
serial = root / "1/serial.log"
host = ("127.0.0.1", 6425)


def read():
    return serial.read_text(errors="replace")


def wait_for(token, offset, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if token in read()[offset:]:
            return
        time.sleep(0.1)
    raise TimeoutError(token)


def frames(s, start, count):
    for n in range(start, start + count):
        s.sendall(f"{n} {40000000 * n} 0 0 9 78 1 2\n".encode())
        time.sleep(0.04)


def pair(s, index):
    s.sendall(f"PAIR {keys[index]}\n".encode())


def offline(start):
    for name in ("battery", "sensor"):
        assert any(
            f"V43 service={name}" in line and "source=None" in line
            for line in read()[start:].splitlines()
        )


for _ in range(240):
    if (root / "1/host.log").exists() and "\nready\n" in (
        root / "1/host.log"
    ).read_text():
        break
    time.sleep(1)
else:
    raise TimeoutError("guest")

keys = (root / "keys").read_text().splitlines()
with socket.create_connection(host) as s:
    pair(s, 0)
    frames(s, 1, 30)
    (root / "control").write_text("deny")
    frames(s, 31, 190)
    wait_for("V5 decision DENIED", 0)
    assert "React Live" not in read() and "V5 battery.snapshot OK" not in read()
    (root / "control").write_text("allow")
    frames(s, 221, 280)
    wait_for("React Live", 0)
    p = len(read())
    pair(s, 0)
    frames(s, 501, 80)
    wait_for("V5 sensors.drain EXPIRED", p)
    offline(p)
    assert "V45 rejected" in read()[p:] and "Some(Phone)" not in read()[p:]
    pair(s, 1)
    frames(s, 1, 50)
    assert "Some(Phone)" in read()[p:]
    p = len(read())
    time.sleep(2.6)
    offline(p)
    frames(s, 51, 20)
    assert "Some(Phone)" not in read()[p:]
    pair(s, 2)
    frames(s, 1, 50)
    p = len(read())
time.sleep(2)
offline(p)
with socket.create_connection(host) as s:
    frames(s, 51, 20)
    assert "Some(Phone)" not in read()[p:]
    pair(s, 3)
    frames(s, 1, 40)
    assert "Some(Phone)" in read()[p:]
    assert "React Live" not in read()[p:]
    s.sendall(b"STOP\n")
print(
    "PASS deny, allow, replay in active session, silent timeout, EOF, re-pair without grant"
)
(root / "control").write_text("stop")
