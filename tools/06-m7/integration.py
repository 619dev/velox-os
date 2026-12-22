"""One offline update, interrupted migration, confirmed trial and joint recovery."""
import os
from pathlib import Path
import signal
import subprocess

import migrate as m
from accept import boot, incoming, proof, slot_b, verify, volume
from board import fixture
from delta import capture, restore
from handoff import preflight
from migration import fsck, inject, migrate
from repair import pin, repair
from selector import Selector, State


def interrupted(trusted):
    def stop(stage, *args):
        if stage == "partial-v2":
            tmp, content = args
            inject(tmp, m.V2, content[:len(content)//2])
            os.kill(os.getpid(), signal.SIGKILL)

    pid = os.fork()
    if not pid:
        migrate(m.BACKUP, trusted, volume, stop)
        os._exit(1)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == -signal.SIGKILL
    assert m.checksum(volume) == trusted
    tmp = volume.with_suffix(".migrating")
    encoded = m.encode(m.export(m.BACKUP))
    assert m.raw(tmp, m.V2) == encoded[:len(encoded)//2]
    migrate(m.BACKUP, trusted, volume)
    assert not tmp.exists()
    m.verify(volume, True)
    print("M67 partial-v2 SIGKILL, original intact, retry verified")


def start(n, selector, marker=None):
    slot, ticket = selector.select()
    assert slot == "B"
    assert (ticket and ticket.attempt == 1) if n == 1 else ticket is None
    part, config = preflight(Path("gpt.raw"), slot, selector.digests[slot])
    assert part == 2
    config = config.rstrip() + " systemd.wants=m5.service"
    if marker:
        config += " velox.checkpoint=" + m.digest(marker)
    (proof / f"{n}.conf").write_text(config + "\n")
    print("M67 boot", n, "B GPT verified")
    health = boot(n, slot, "trial" if ticket else "restored", "gpt.raw",
                  config.split("APPEND ")[1])
    raw = (proof / str(n) / "serial.log").read_bytes()
    assert b"EXT4-fs (vda2): mounted filesystem" in raw
    assert (b"M67 checkpoint verified" if marker else b"M67 pre-checkpoint") in raw
    if marker:
        assert m.raw(volume, "/checkpoint.bin") == marker
    if ticket:
        selector.confirm(ticket, **health)
    assert selector.read() == State("B")
    print("M67 readback", n, "v2, note, JPEG, shutdown, fsck OK")


def run():
    subprocess.run(["./acceptance", "sign"], check=True)
    verify(incoming, signature="other", reject="Signature")
    approved = verify(incoming)
    m.publish(incoming, slot_b)
    assert verify(slot_b) == approved
    print("M67 signed B verified")
    trusted = m.checksum(m.SOURCE)
    m.copy_checked(m.SOURCE, m.BACKUP, trusted)
    m.copy_checked(m.BACKUP, volume, trusted)
    interrupted(trusted)
    roots = {"A": Path("A.raw"), "B": slot_b}
    hashes = {"A": m.checksum(roots["A"]), "B": approved}
    fixture(roots)
    selector = Selector(".", hashes)
    selector.save(State())
    selector.stage()
    start(1, selector)

    backup = Path("confirmed")
    backup.mkdir()
    state_pin = pin(selector)
    Selector(backup, hashes).save(selector.read())
    marker = os.urandom(32)
    inject(volume, "/checkpoint.bin", marker)
    fsck(volume)
    latest = m.checksum(volume)
    patch = Path("change.delta")
    delta_pin = capture(m.BACKUP, volume, patch)
    assert patch.stat().st_size < volume.stat().st_size
    print("M67 checkpoint bytes", patch.stat().st_size)

    Path("state").write_bytes(b"torn")
    with volume.open("r+b") as f:
        f.truncate(4096)
    selector = Selector(".", hashes)
    try:
        selector.select()
    except ValueError:
        print("M67 damaged state rejected")
    else:
        raise AssertionError("booted with torn metadata")
    restore(m.BACKUP, patch, delta_pin, volume)
    assert m.checksum(volume) == latest
    fsck(volume)
    m.verify(volume, True)
    assert m.raw(volume, "/checkpoint.bin") == marker
    print("M67 delta restored byte-identically")
    assert verify(slot_b) == approved
    assert repair(selector, backup, state_pin) == "B"
    print("M67 confirmed B repaired")
    start(2, selector, marker)
    assert m.checksum(m.SOURCE) == m.checksum(m.BACKUP) == trusted
    print("M67 PASS")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    run()
