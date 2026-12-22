"""Drive an offline recovery using independent processes with no shared Python state."""
import os
from pathlib import Path
import signal
import subprocess
import sys

import migrate as m
from accept import boot, incoming, proof, slot_b, verify, volume
from board import fixture
from handoff import preflight, with_dtb
from migration import fsck, inject, migrate
from selector import Selector, State
from vault import Vault
from pack import pack

vault = Vault(".", "/trust")


def setup():
    subprocess.run(["./acceptance", "sign"], check=True)
    approved = verify(incoming)
    m.publish(incoming, slot_b)
    roots = {"A": Path("A.raw"), "B": slot_b}
    hashes = {"A": m.checksum(roots["A"]), "B": approved}
    fixture(roots)
    subprocess.run("""qemu-system-aarch64 -machine virt-9.2,gic-version=3,dumpdtb=board.dtb
        -cpu cortex-a57 -smp 2 -m 3072 -nodefaults -display none -nic none -accel tcg""".split(),
                   check=True)
    pack(Path("board.dtb"))
    files = {name: m.checksum(Path(name)) for name in
             ("Image", "initrd.img", "board.dtb", "system.pub", "signed", "manifest")}
    before = m.checksum(m.SOURCE)
    m.copy_checked(m.SOURCE, m.BACKUP, before)
    migrate(m.BACKUP, before, volume)
    fsck(volume)
    # Start from an already confirmed B, as exercised by M7.
    Selector(".", hashes).save(State("B"))
    vault.provision()
    vault.seal(1, hashes, None, files)
    marker = os.urandom(32)
    inject(volume, "/checkpoint.bin", marker)
    fsck(volume)
    vault.seal(2, hashes, m.digest(marker), files)
    print("M68 sealed generations 1 and 2")
    Path("state").write_bytes(b"torn")
    with volume.open("r+b") as f:
        f.truncate(4096)
    try:
        vault.authorize(1)
    except ValueError as exc:
        assert str(exc) == "stale generation"
        print("M68 rejected generation 1")
    else:
        raise AssertionError("old checkpoint accepted")
    vault.authorize(2)


def restart(point):
    def cut(stage):
        if stage == point:
            os.kill(os.getpid(), signal.SIGKILL)
    vault.recover(2, cut)


def launch():
    try:
        vault.recover(2)
    except ValueError as exc:
        assert str(exc) == "recovery not authorized"
        print("M68 rejected consumed generation 2")
    else:
        raise AssertionError("duplicate recovery")
    record = vault.ready(2)
    for name, expected in record["files"].items():
        assert m.checksum(Path(name)) == expected
    assert verify(slot_b) == record["hashes"]["B"]
    slot, ticket = Selector(".", record["hashes"]).select()
    assert slot == "B" and ticket is None
    number, config = preflight(Path("gpt.raw"), slot, record["hashes"][slot])
    assert number == 2
    pins = Path("boot.pins")
    pins.write_text("".join(f"{record['files'][k]}  {k}\n"
                            for k in ("Image", "initrd.img", "board.dtb")))
    config = with_dtb(config, Path("."), pins).rstrip()
    config += " systemd.wants=m5.service velox.checkpoint=" + record["marker"]
    (proof / "boot.conf").write_text(config + "\n")
    fsck(volume)
    m.verify(volume, True)
    print("M68 persisted pins, signed B, GPT and boot files verified")
    boot(1, slot, "restored", "gpt.raw", config.split("APPEND ")[1], "board.dtb")
    trace = (proof / "1/serial.log").read_bytes()
    assert b"EXT4-fs (vda2): mounted filesystem" in trace
    assert b"M67 checkpoint verified" in trace
    assert m.digest(m.raw(volume, "/checkpoint.bin")) == record["marker"]
    assert m.checksum(m.SOURCE) == m.checksum(m.BACKUP)
    print("M68 external DTB boot, Notes, JPEG, shutdown and fsck OK")


def worker(command, *args):
    return subprocess.run([sys.executable, "-Bu", __file__, command, *args]).returncode


if __name__ == "__main__":
    if not __debug__ or Path.cwd() != Path("/work"):
        raise RuntimeError("run only in the disposable builder")
    if len(sys.argv) == 1:
        assert worker("setup") == 0
        for point in ("volume", "synced", "renamed", "committed"):
            assert worker("restart", point) == -signal.SIGKILL
            print("M68 SIGKILL", point)
        assert worker("launch") == 0
        print("M68 PASS")
    elif sys.argv[1] == "setup":
        setup()
    elif sys.argv[1] == "restart":
        restart(sys.argv[2])
    elif sys.argv[1] == "launch":
        launch()
    else:
        raise ValueError("unexpected phase")
