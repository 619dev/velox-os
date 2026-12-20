"""Diagnostic guest only. Root-only vappd endpoint and bounded virtio messages."""

import hashlib
import os
import select
import socket
import struct
import time
from pathlib import Path

root = Path("/run/m6")
root.mkdir(mode=0o755, exist_ok=True)
mode = root / "mode"
label = root / "label"
names = ["", "audio.play", "network.observe", "camera.capture"]
listener = socket.socket(socket.AF_UNIX)
listener.bind(str(root / "control"))
os.chmod(root / "control", 0o600)
listener.listen(1)
for _ in range(40):
    ports = [
        p.parent.name
        for p in Path("/sys/class/virtio-ports").glob("*/name")
        if p.read_text().strip() == "org.velox.m6"
    ]
    if len(ports) == 1 and Path("/dev", ports[0]).exists():
        break
    time.sleep(0.2)
print("M56 ports", ports, list(Path("/dev").glob("vport*")), flush=True)
port = os.open(Path("/dev", ports[0]), os.O_RDWR)
seq = 0


def recv(n):
    end = time.monotonic() + 4
    b = bytearray()
    while len(b) < n:
        if not select.select([port], [], [], max(0, end - time.monotonic()))[0]:
            raise TimeoutError
        part = os.read(port, n - len(b))
        if not part:
            raise EOFError
        b.extend(part)
    return bytes(b)


def exchange(op=0, payload=b""):
    global seq
    seq += 1
    data = memoryview(struct.pack(">IB", seq, op) + payload)
    while data:
        n = os.write(port, data)
        if not n:
            raise EOFError
        data = data[n:]
    ack, kind, epoch, size = struct.unpack(">IBII", recv(13))
    if (
        ack != seq
        or kind >= len(names)
        or size > {0: 0, 2: 12, 3: 2, 4: 0, 5: 754688, 6: 0}[op]
    ):
        raise ValueError("reply")
    return (kind, epoch), recv(size)


def update(path, text):
    tmp = path.with_suffix(".next")
    tmp.write_text(text)
    tmp.replace(path)


def blob(c, data):
    c.sendall(str(len(data)).encode() + b"\n" + data)


def grant(c, pair):
    f = c.makefile("rb", buffering=0)
    kind, epoch = pair
    if f.readline(16) != f"{epoch}\n".encode():
        raise ValueError("stale")
    cmd = f.readline(48)
    if not kind or cmd != [b"", b"audio 96044\n", b"snapshot\n", b"camera\n"][kind]:
        raise ValueError("operation")

    def ask(op, data=b""):
        key, b = exchange(op, data)
        if key != pair:
            raise ConnectionError
        return b

    if kind == 1:
        wave = bytearray()
        while len(wave) < 96044:
            data = c.recv(96044 - len(wave))
            if not data:
                raise EOFError
            wave.extend(data)
        pcm = wave[44:]
        if pcm != (b"\x00\x10" * 24 + b"\x00\xf0" * 24) * 1000:
            raise ValueError("tone")
        c.sendall(b"OK\n")
    elif kind == 2:
        c.sendall(b"0 Unknown\n")
    else:
        ask(4)
        c.sendall(b"Phone\n")
    print("M56 open", kind, epoch, flush=True)
    n = 0
    state = "Unknown"
    still = None
    review = False
    until = time.monotonic() + (115 if kind == 3 else 58)
    next_sample = 0
    while time.monotonic() < until:
        if select.select([c], [], [], 0.1)[0]:
            line = f.readline(32)
            if not line:
                break
            if kind == 1 and line == b"Status\n":
                c.sendall(f"{48000 * n} 8 false false\n".encode())
            elif kind == 2 and line == b"snapshot\n":
                c.sendall(f"{n} {state}\n".encode())
            elif kind == 3 and line == b"frame\n":
                blob(c, still[:230400] if still else bytes(230400))
            elif kind == 3 and line == b"shot\n" and still and not review:
                review = True
                blob(c, still[:230400])
            elif kind == 3 and line == b"save\n" and review and still:
                ask(0)
                blob(c, still[230400:])
                print("M56 delivered", epoch, flush=True)
                return
            elif kind == 3 and line == b"retake\n" and review:
                still = None
                review = False
                ask(4)
                c.sendall(b"OK\n")
            else:
                raise ValueError("state")
        now = time.monotonic()
        if kind == 1 and n < 10:
            a, b, route = struct.unpack(">III", ask(2, pcm))
            if a != 48000 or b != a:
                raise ValueError("frames")
            n += 1
            print("M56 played", epoch, n, a, b, route, flush=True)
            update(label, f"Audio {n}/10")
        elif kind == 2 and now >= next_sample:
            net, ok = ask(3)
            if net > 3 or ok > 1:
                raise ValueError("link")
            state = "Verified" if ok else ("Down" if not net else "Unverified")
            n += 1
            update(label, ["Offline", "Wi-Fi", "Mobile", "Other"][net])
            print("M56 link", epoch, n, net, ok, flush=True)
            next_sample = now + 0.6
        elif kind == 3 and still is None:
            b = ask(5)
            if b:
                if not (b[230400:230402] == b"\xff\xd8" and b.endswith(b"\xff\xd9")):
                    raise ValueError("jpeg")
                still = b
                print(
                    "M56 received",
                    epoch,
                    hashlib.sha256(b[230400:]).hexdigest(),
                    flush=True,
                )
        else:
            ask(0)
    print("M56 closed", kind, epoch, n, flush=True)
    if kind != 3:
        exchange(6)


print("M56 waiting", flush=True)
while not select.select([port], [], [], 0.25)[0] or not os.read(port, 1):
    time.sleep(0.1)
pair = (0, 0)
while True:
    try:
        current, _ = exchange()
        if current != pair:
            pair = current
            mode.unlink(missing_ok=True)
            label.unlink(missing_ok=True)
            if pair[0]:
                update(label, ["", "Audio", "Link", "Photo"][pair[0]])
                update(mode, f"{names[pair[0]]} {pair[1]}")
            print("M56 pair", *pair, flush=True)
        if select.select([listener], [], [], 0.2)[0]:
            with listener.accept()[0] as c:
                c.settimeout(2)
                try:
                    grant(c, pair)
                except (ValueError, OSError, struct.error, EOFError):
                    print("M56 interrupted", *pair, flush=True)
                    mode.unlink(missing_ok=True)
                    pair = (0, 0)
    except Exception:
        mode.unlink(missing_ok=True)
        label.unlink(missing_ok=True)
        raise
