"""Single-writer host selector for disposable, preverified QEMU roots."""
from dataclasses import asdict, dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import secrets


@dataclass(frozen=True)
class State:
    active: str = "A"
    trial: str | None = None
    generation: str = ""
    attempt: int = 0


class Selector:
    def __init__(self, directory, digests, hook=lambda stage: None):
        self.base = Path(directory)
        self.digests = digests
        self.hook = hook

    def valid(self, slot):
        try:
            with (self.base / f"{slot}.raw").open("rb") as f:
                return hashlib.file_digest(f, "sha256").hexdigest() == self.digests[slot]
        except OSError:
            return False

    def read(self):
        checksum, payload = (self.base / "state").read_bytes().split(b"\n", 1)
        if hashlib.sha256(payload).hexdigest().encode() != checksum:
            raise ValueError("metadata checksum")
        s = State(**json.loads(payload))
        if (s.active not in ("A", "B") or s.trial not in (None, "A", "B")
                or s.active == s.trial or type(s.attempt) is not int or not 0 <= s.attempt <= 2
                or (s.trial is None and (s.attempt or s.generation))
                or (s.trial and not s.generation)):
            raise ValueError("metadata fields")
        return s

    def save(self, state):
        payload = json.dumps(asdict(state), sort_keys=True).encode()
        temp = self.base / "next"
        with temp.open("wb") as f:
            f.write(hashlib.sha256(payload).hexdigest().encode() + b"\n")
            f.flush()
            self.hook("partial")
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
            self.hook("synced")
        os.replace(temp, self.base / "state")
        self.hook("renamed")
        fd = os.open(self.base, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self.hook("durable")

    def stage(self):
        s = self.read()
        candidate = "B" if s.active == "A" else "A"
        if s.trial or not self.valid(candidate):
            raise ValueError("busy or invalid image")
        self.save(State(s.active, candidate, secrets.token_hex(16)))

    def select(self, rescue=False):
        if rescue:
            if not self.valid("A"):
                raise ValueError("rescue image unavailable")
            return "A", None
        s = self.read()
        if s.trial and s.attempt < 2 and self.valid(s.trial):
            ticket = replace(s, attempt=s.attempt + 1)
            self.save(ticket)
            return ticket.trial, ticket
        if not self.valid(s.active):
            raise ValueError("confirmed image unavailable")
        if s.trial:
            self.save(State(s.active))
        return s.active, None

    def confirm(self, ticket, *, data, services, desktop, input_ok):
        if (ticket is None or not ticket.trial or not ticket.attempt or ticket != self.read()
                or not all((data, services, desktop, input_ok)) or not self.valid(ticket.trial)):
            raise ValueError("invalid receipt, health or image")
        self.save(State(ticket.trial))
