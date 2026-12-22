"""Single-writer lab. The trusted directory must be independent of replaceable media."""
import json
import os
from pathlib import Path

from delta import capture, restore
from migrate import checksum, digest, encode, publish, require
from repair import pin, repair
from selector import Selector, State


def save(path, data):
    tmp = path.with_suffix(".next")
    tmp.unlink(missing_ok=True)
    with tmp.open("xb") as f:
        f.write(encode(data))
    publish(tmp, path)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Vault:
    def __init__(self, media, trusted):
        self.media = Path(media)
        self.head = Path(trusted) / "head"
        self.base = self.media / "backup.raw"
        self.live = self.media / "data.raw"

    def provision(self):
        # Only on a newly provisioned trust store. Recovery never creates one.
        self.head.parent.mkdir(mode=0o700)
        save(self.head, {"generation": 0, "status": "empty"})
        sync_dir(self.head.parent.parent)

    def read(self):
        return json.loads(self.head.read_bytes())

    def seal(self, generation, hashes, marker, files):
        old = self.read()
        require(generation == old["generation"] + 1 and old["status"] != "restoring",
                "generation conflict")
        selector = Selector(self.media, hashes)
        state_hash = pin(selector)
        slot = selector.read().active
        folder = self.media / str(generation)
        folder.mkdir(exist_ok=True)
        Selector(folder, hashes).save(State(slot))
        require(checksum(folder / "state") == state_hash, "checkpoint state")
        patch = capture(self.base, self.live, folder / "delta")
        record = dict(generation=generation, slot=slot, hashes=hashes, marker=marker,
                      files=files, state=state_hash, base=checksum(self.base),
                      target=checksum(self.live), patch=patch)
        save(folder / "record", record)
        sync_dir(self.media)
        save(self.head, dict(generation=generation, status="sealed", pin=digest(encode(record))))

    def checked(self, generation):
        head = self.read()
        require(head["generation"] == generation, "stale generation")
        folder = self.media / str(generation)
        raw = (folder / "record").read_bytes()
        require(digest(raw) == head["pin"], "untrusted record")
        record = json.loads(raw)
        require(record["generation"] == generation, "wrong generation")
        require(checksum(folder / "state") == record["state"] and
                checksum(folder / "delta") == record["patch"] and
                checksum(self.base) == record["base"], "changed recovery input")
        return head, record

    def authorize(self, generation):
        # The lab explicitly authorizes only the injected truncation.
        head, _ = self.checked(generation)
        require(head["status"] == "sealed", "already authorized or consumed")
        require(self.live.stat().st_size == 4096, "not the injected fault")
        save(self.head, dict(head, status="restoring", damaged=checksum(self.live)))

    def recover(self, generation, hook=lambda point: None):
        head, record = self.checked(generation)
        require(head["status"] == "restoring", "recovery not authorized")
        folder = self.media / str(generation)
        current = checksum(self.live)
        require(current in (head["damaged"], record["target"]), "unexpected live writes")
        selector = Selector(self.media, record["hashes"], hook)
        try:
            state = selector.read()
        except (FileNotFoundError, ValueError, TypeError):
            pass
        else:
            require(state == State(record["slot"]), "live state conflict")
        if current != record["target"]:
            require(selector.valid(record["slot"]), "invalid root before restore")
            restore(self.base, folder / "delta", record["patch"], self.live)
        require(checksum(self.live) == record["target"], "wrong restored data")
        hook("volume")
        repair(selector, folder, record["state"])
        sync_dir(self.media)
        hook("repaired")
        save(self.head, dict(head, status="consumed"))
        hook("committed")

    def ready(self, generation):
        head, record = self.checked(generation)
        require(head["status"] == "consumed", "incomplete recovery")
        require(checksum(self.live) == record["target"] and
                checksum(self.media / "state") == record["state"], "post-recovery change")
        return record
