"""Offline end-to-end acceptance. Run only inside the disposable builder."""
import csv
import os
from pathlib import Path
import subprocess
import time

import migrate as m
from selector import Selector, State

lab = Path(__file__).parent
proof = Path("/proof")
volume = Path("data.raw")
incoming = Path("incoming.raw")
slot_b = Path("B.raw")
m.ROOT = Path("/work")
m.BACKUP = Path("backup.raw")


def verify(image, signature="signed", percent="65", reject=None):
    result = subprocess.run(["./acceptance", "verify", signature, percent, image],
                            stdout=subprocess.PIPE, text=True)
    value = result.stdout.strip()
    if reject:
        assert result.returncode == 2 and value == reject, (value, reject)
        print("M65 rejected", reject)
    else:
        result.check_returncode()
        assert len(value) == 64
        return value


def flip():
    with incoming.open("r+b") as f:
        byte = f.read(1)[0]
        f.seek(0)
        f.write(bytes([byte ^ 1]))


def guest(n, root, append, event, ui, dtb=None):
    directory = proof / str(n)
    directory.mkdir()
    log = directory / "serial.log"
    log.touch()
    Path("serial.log").unlink(missing_ok=True)
    Path("serial.log").symlink_to(log)
    Path("control").unlink(missing_ok=True)
    args = """qemu-system-aarch64 -nodefaults -no-reboot -machine virt-9.2,gic-version=3
    -accel tcg -cpu cortex-a57 -smp 2 -m 3072 -nic none -monitor none -display none
    -qmp unix:control,server=on,wait=off -device virtio-gpu-pci,xres=720,yres=1440
    -device virtio-keyboard-pci -device virtio-tablet-pci -device virtio-multitouch-pci,id=panel
    -kernel Image -initrd initrd.img -serial file:serial.log""".split()
    args += ["-drive", f"if=none,id=root,file={root},format=raw,snapshot=on",
             "-device", "virtio-blk-pci,drive=root", "-drive", "if=none,id=data,file=data.raw,format=raw",
             "-device", "virtio-blk-pci,drive=data,serial=velox-data",
             "-append", append]
    if dtb is not None:
        args += ["-dtb", str(dtb)]
    proc = subprocess.Popen(args)
    cut = event.endswith("-cut")
    try:
        if event == "lock-cut":
            required = [b"desktop page=Locked", b"M65 B schema=2", b"V4 ready volume="]
            if os.getenv("ROOT_PIN") in ("06-m13", "06-m16"):
                required.append(b"systemd[1]: Started velox-resource@network.service")
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline and proc.poll() is None:
                raw = log.read_bytes()
                if all(t in raw for t in required):
                    break
                time.sleep(.25)
            else:
                raise TimeoutError("candidate did not reach lock screen")
        else:
            env = dict(os.environ, VELOX_PROOF=str(directory), EVENT=event)
            with (directory / "host.log").open("w") as host:
                subprocess.run(["python3", "-Bu", ui], check=True, timeout=270,
                               stdout=host, stderr=subprocess.STDOUT, env=env)
        if cut:
            proc.kill()
            assert proc.wait(timeout=15) == -9
        else:
            assert proc.wait(timeout=120) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    raw = log.read_bytes()
    assert not any(t in raw for t in (b"Kernel panic", b"EXT4-fs error", b"Traceback (", b"layout timed out"))
    assert (b"reboot: Power down" in raw) == (not cut)
    return raw


def boot(n, slot, event, root=None, append=None, dtb=None, journal=None):
    cut = event.endswith("-cut")
    if append is None:
        append = ("console=ttyAMA0 root=/dev/vda rootfstype=ext4 ro rootwait "
             "systemd.mask=serial-getty@ttyAMA0.service systemd.log_target=console "
             "systemd.unit=multi-user.target" + (" systemd.wants=m5.service" if slot == "B" else ""))
    if os.getenv("ROOT_PIN") in ("06-m13", "06-m16") and slot == "B":
        append = append.replace("systemd.log_target=console", "systemd.log_target=kmsg")
    raw = guest(n, root or f"{slot}.raw", append, event, lab / "ui.py", dtb)
    if journal is None:
        journal = root is None and n in (2, 3)
    assert (b"EXT4-fs (vdb): recovery complete" in raw) == journal
    assert (b"M65 B schema=2 notes=10 jpeg=10" in raw) == (slot == "B")
    health = dict(data=any(b"EXT4-fs (vdb)" in line and b" r/w " in line for line in raw.splitlines()),
                  services=b"V4 ready volume=" in raw, desktop=b"desktop page=Home" in raw,
                  input_ok=b"V5 files.read OK" in raw and b"V5 storage.get OK" in raw)
    if event != "lock-cut":
        assert all(health.values()), health
    if not cut:
        subprocess.run(["e2fsck", "-fn", volume], check=True)
        m.verify(volume, event != "rescue")
    return health


def run():
    assert __debug__
    before = m.checksum(m.SOURCE)
    subprocess.run(["./acceptance", "sign"], check=True)
    verify(incoming, signature="other", reject="Signature")
    verify(incoming, percent="49", reject="Power")
    flip()
    verify(incoming, reject="Content")
    flip()
    assert not slot_b.exists() and not volume.exists() and m.checksum(m.SOURCE) == before
    approved = verify(incoming)
    m.publish(incoming, slot_b)
    assert verify(slot_b) == approved
    print("M65 signed slot published")
    m.prepare()
    m.publish(Path("candidate.raw"), volume)
    hashes = {"A": m.checksum(Path("A.raw")), "B": approved}
    selector = Selector(".", hashes)
    selector.save(State())
    with (proof / "results.csv").open("w", newline="") as out:
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow("boot event slot attempt confirmed v2 notes_ui".split())
        for n, (event, target, attempt, confirmed) in enumerate([
            ("lock-cut", "B", 1, "A"), ("read-cut", "B", 2, "A"),
            ("rollback", "A", 0, "A"), ("confirm", "B", 1, "B"),
            ("restart", "B", 0, "B"), ("rescue", "A", 0, "unreadable")], 1):
            selector = Selector(".", hashes)
            if n in (1, 4):
                assert verify(slot_b) == approved
                selector.stage()
            if event == "rescue":
                Path("state").write_bytes(b"torn")
                with volume.open("r+b") as f:
                    f.truncate(4096)
                try:
                    selector.select()
                except ValueError:
                    pass
                else:
                    raise AssertionError("accepted corrupt metadata")
                m.copy_checked(m.BACKUP, volume, before)
                assert m.checksum(volume) == before
            slot, ticket = selector.select(rescue=event == "rescue")
            assert slot == target and (ticket.attempt if ticket else 0) == attempt
            print("M65 boot", n, event, slot)
            if n == 1:
                stale = ticket
            health = boot(n, slot, event)
            if event == "confirm":
                try:
                    selector.confirm(stale, **health)
                except ValueError:
                    print("M65 rejected stale receipt")
                else:
                    raise AssertionError("stale receipt")
                selector.confirm(ticket, **health)
            if event != "rescue":
                assert selector.read().active == confirmed
            writer.writerow([n, event, slot, attempt, confirmed, int(event != "rescue"),
                             int(health["input_ok"])])
            out.flush()
    assert m.checksum(m.BACKUP) == m.checksum(m.SOURCE) == before
    print("M65 PASS")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    run()
