"""Host-side one-shot readiness check on an already open byte stream."""
import os
import re
import secrets
import select
import time


def label(value):
    if not isinstance(value, str) or not re.fullmatch("[a-f0-9]{32}", value):
        raise ValueError("invalid live receipt label")
    return value.encode("ascii")


class Stream:
    def __init__(self, rx, tx):
        self.rx = rx
        self.tx = tx
        self.pending = bytearray()

    def line(self, deadline, limit=96):
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError("serial receive timeout")
            pos = self.pending.find(b"\n")
            if pos >= limit or (pos < 0 and len(self.pending) >= limit):
                raise ValueError("oversized serial line")
            if pos >= 0:
                data = bytes(self.pending[:pos+1])
                del self.pending[:pos+1]
                return data
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.rx], [], [], left)[0]:
                raise TimeoutError("serial receive timeout")
            data = os.read(self.rx, 4096)
            if not data:
                raise EOFError("serial link closed")
            self.pending.extend(data)

    def send(self, data, deadline):
        while data:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([], [self.tx], [], left)[1]:
                raise TimeoutError("serial send timeout")
            n = os.write(self.tx, data)
            if not n:
                raise EOFError("serial write failed")
            data = data[n:]


def open_usb(stream, run, deadline):
    stream.send(b"VX1 OPEN " + label(run)[:16] + b"\n", deadline)


def exchange(stream, run, deadline, *, confirm_close=False):
    token = label(run)
    if stream.line(deadline) != b"VX1 HELLO " + token + b"\n" or stream.pending:
        raise ValueError("unexpected serial greeting")
    challenge = label(secrets.token_hex(16))
    if challenge == token:
        raise ValueError("reused challenge")
    stream.send(b"VX1 PING " + challenge + b"\n", deadline)
    expected = b"VX1 READY " + token + b" " + challenge + b"\n"
    if stream.line(deadline) != expected or stream.pending:
        raise ValueError("invalid readiness response")
    stream.send(b"VX1 ACK " + challenge + b"\n", deadline)
    if stream.line(deadline) != b"VX1 DONE " + challenge + b"\n":
        raise ValueError("acknowledgment not confirmed")
    result = dict(run_matched=True, challenge_matched=True, ack_confirmed=True)
    if confirm_close:
        if stream.pending:
            raise ValueError("unexpected bytes after USB completion")
        stream.send(b"VX1 CLOSE " + token + b" " + challenge + b"\n", deadline)
        expected = b"VX1 CLOSED " + token + b" " + challenge + b"\n"
        if stream.line(deadline) != expected or stream.pending:
            raise ValueError("USB close acceptance not confirmed")
        stream.send(b"VX1 RELEASE " + challenge + b"\n", deadline)
        result.update(close_sent=True, close_accepted=True, release_sent=True)
    return result
