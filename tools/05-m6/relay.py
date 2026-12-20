"""Local, fixed-operation USB exchange. No files, shell commands or URLs on the wire."""

import hashlib
import struct
import sys
import socket
import subprocess
import time
from pathlib import Path

adb = Path.home() / "Library/Android/sdk/platform-tools/adb"
package = "org.velox.medialab"
modes = ["off", "audio", "network", "camera"]


def usb(*args):
    return subprocess.check_output(
        [adb, "-d", *args], text=True, timeout=6, stderr=subprocess.DEVNULL
    ).strip()


def read(stream, n):
    buf = bytearray()
    while len(buf) < n:
        block = stream.read(n - len(buf))
        if not block:
            raise EOFError()
        buf.extend(block)
    return bytes(buf)


class Phone:
    port = None
    sock = None
    mode = 0
    seq = 0
    epoch = 0
    armed = False
    count = 0

    def detach(self):
        if self.sock:
            self.stream.close()
            self.sock.close()
            self.sock = None
        if self.port:
            try:
                usb("forward", "--remove", self.port)
            except Exception:
                print("CHECK FORWARD", self.port)
            self.port = None
        if self.mode:
            print("END", self.epoch, self.mode, self.count)
        self.mode = 0
        self.armed = False

    def attach(self, mode):
        self.detach()
        if usb("shell", "getprop", "ro.product.model") != "PJD110":
            raise ValueError("model")
        self.epoch += 1
        self.count = self.seq = 0
        self.preview = False
        self.live = False
        self.port = "tcp:" + usb("forward", "tcp:0", "localabstract:velox.media6")
        usb("shell", "am", "start", "-S", "-n", package + "/.Lab", "--es", "mode", mode)
        time.sleep(0.85)
        self.sock = socket.create_connection(("127.0.0.1", int(self.port[4:])), 2.5)
        self.stream = self.sock.makefile("rb", buffering=0)
        self.mode = modes.index(mode)
        print("PAIR", self.epoch, mode)
        if self.mode == 1:
            ack = struct.unpack(">III", self.rpc(1))
            if ack[:2] != (4800, 4800):
                raise ValueError("silent")
            print("SILENT", self.epoch, *ack)
        self.armed = self.mode != 1

    def rpc(self, op, payload=b""):
        self.seq += 1
        self.sock.sendall(struct.pack(">IB", self.seq, op) + payload)
        seq, n = struct.unpack(">II", read(self.stream, 8))
        if seq != self.seq or n > {0: 1, 1: 12, 2: 12, 3: 2, 4: 0, 5: 754688}[op]:
            raise ValueError("reply")
        return read(self.stream, n)

    def handle(self, op, data):
        if not self.mode:
            return b""
        if op == 0:
            # Once the guest closes a live view without a still, end this USB session.
            if self.mode == 3 and self.live:
                self.detach()
                return b""
            ready = self.rpc(0)
            if ready == b"\x01" and not self.armed:
                self.armed = True
                print("APPROVED", self.epoch)
            return b""
        if op == 6:
            self.detach()
            return b""
        if not self.armed or op not in [(), (2,), (3,), (4, 5)][self.mode]:
            raise ValueError("scope")
        if op == 2 and (
            self.count >= 10 or data != (b"\x00\x10" * 24 + b"\x00\xf0" * 24) * 1000
        ):
            raise ValueError("pcm")
        if op == 4:
            self.live = True
        if op == 5 and not self.preview and self.rpc(0) == b"\x01":
            self.preview = True
            print("PREVIEW", self.epoch)
        b = self.rpc(op, data)
        if op == 5 and b:
            self.live = False
        if op in (2, 3) or (op == 5 and b):
            self.count += 1
            if op == 2:
                print("TONE", self.epoch, self.count, *struct.unpack(">III", b))
            if op == 3:
                print("LINK", self.epoch, self.count, *b)
            if op == 5:
                print(
                    "PHOTO",
                    self.epoch,
                    self.count,
                    hashlib.sha256(b[230400:]).hexdigest(),
                )
        return b


def main():
    batch = sys.argv[1]
    if not batch.isalnum():
        raise ValueError("batch")
    root = Path("out/05m6") / batch
    p = Phone()
    proc = subprocess.Popen(
        [
            "docker",
            "exec",
            "-i",
            "velox-m6-" + batch,
            "python3",
            "-I",
            "/tools/05-m6/proxy.py",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        bufsize=0,
    )
    last = 0
    try:
        proc.stdin.write(b"!")
        while True:
            seq, op = struct.unpack(">IB", read(proc.stdout, 5))
            if seq != last + 1 or op not in (0, 2, 3, 4, 5, 6):
                raise ValueError("wire")
            last = seq
            data = read(proc.stdout, 96000) if op == 2 else b""
            response = b""
            try:
                path = root / "select"
                if path.exists():
                    mode = path.read_text().strip()
                    path.unlink()
                    if mode == "off":
                        p.detach()
                    elif mode in modes and op == 0:
                        p.attach(mode)
                    else:
                        raise ValueError("mode")
                response = p.handle(op, data)
            except Exception as e:
                print("DROP", p.epoch, type(e).__name__)
                p.detach()
            record = memoryview(
                struct.pack(
                    ">IBII", seq, p.mode if p.armed else 0, p.epoch, len(response)
                )
                + response
            )
            while record:
                record = record[proc.stdin.write(record) :]
    except EOFError:
        print("GUEST CLOSED")
    finally:
        p.detach()
        proc.stdin.close()
        proc.wait(timeout=5)


if __name__ == "__main__":
    main()
