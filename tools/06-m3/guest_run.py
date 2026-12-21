"""Power cuts kill only the QEMU child in this isolated lab."""
import csv
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import time

from selector import Selector, State


def boot(n, slot, cut):
    log = Path(f"/proof/{n}.log")
    Path("control").unlink(missing_ok=True)
    args = """qemu-system-aarch64 -nodefaults -no-reboot -machine virt-9.2,gic-version=3
    -accel tcg -cpu cortex-a57 -smp 2 -m 3072 -nic none -monitor none -display none
    -qmp unix:control,server=on,wait=off -device virtio-gpu-pci,xres=720,yres=1440
    -device virtio-keyboard-pci -device virtio-tablet-pci -device virtio-multitouch-pci,id=panel
    -kernel /base/Image -initrd /base/initrd.img""".split()
    args += ["-serial", f"file:{log}", "-drive", f"if=none,id=root,file={slot}.raw,format=raw,snapshot=on",
             "-device", "virtio-blk-pci,drive=root", "-drive", "if=none,id=data,file=data.raw,format=raw",
             "-device", "virtio-blk-pci,drive=data,serial=velox-data",
             "-append", "video=Virtual-1:720x1440@60e console=ttyAMA0 root=/dev/vda rootfstype=ext4 "
             "ro rootwait systemd.mask=serial-getty@ttyAMA0.service systemd.log_target=console "
             "systemd.unit=multi-user.target" + (" systemd.wants=slot.service" if slot == "B" else "")]
    proc = subprocess.Popen(args)
    def wait(token):
        deadline = time.monotonic() + 180
        while proc.poll() is None and time.monotonic() < deadline:
            if log.exists() and token in log.read_bytes():
                return
            time.sleep(.2)
        raise RuntimeError(token)
    try:
        wait(b"desktop page=Locked")
        wait(b"V4 ready volume=")
        if slot == "B":
            wait(b"M63 candidate B")
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(10)
            sock.connect("control")
            stream = sock.makefile("rwb", buffering=0)
            assert "QMP" in json.loads(stream.readline())
            def command(name, **args):
                stream.write(json.dumps(dict(execute=name, arguments=args)).encode()+b"\n")
                while True:
                    response = json.loads(stream.readline())
                    if "event" not in response:
                        return response["return"]
            def key(k):
                command("send-key", keys=[dict(type="qcode", data=k)])
                time.sleep(.5)
            command("qmp_capabilities")
            time.sleep(2)
            if cut != "locked":
                key("ret")
                wait(b"desktop page=Home")
            if cut:
                proc.kill()
                assert proc.wait(timeout=15) == -9
            else:
                for _ in range(4):
                    key("tab")
                key("ret")
                wait(b"desktop page=System")
                time.sleep(2)
                command("system_powerdown")
                assert proc.wait(timeout=120) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    raw = log.read_bytes()
    assert (b"reboot: Power down" in raw) == (not cut)
    assert not any(t in raw for t in (b"Kernel panic", b"EXT4-fs error", b"layout timed out"))
    if not cut:
        subprocess.run(["e2fsck","-fn","data.raw"],check=True)
    for name in ("sentinel", "volume", "state"):
        assert subprocess.check_output(["debugfs","-R","cat /"+name,"data.raw"]) == Path("seed",name).read_bytes()
    return dict(data=any(b"EXT4-fs (vdb)" in line and b"r/w with ordered data mode" in line for line in raw.splitlines()),
                services=b"V4 ready volume=" in raw, desktop=b"desktop page=Home" in raw,
                input_ok=b"desktop page=System" in raw)


if not __debug__:
    raise RuntimeError("assertions required")
with open("B.raw","rb") as f:
    hashes = {"A": Path("/baseline").read_text().splitlines()[-1].split()[0],
              "B": hashlib.file_digest(f,"sha256").hexdigest()}
selector = Selector(".", hashes)
selector.save(State())
with open("/proof/results.csv","w",newline="") as output:
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["boot","slot","attempt","event","confirmed_after","data_equal"])
    for n, (expected, event) in enumerate([
        ("B","locked"), ("B","home"), ("A","rollback"),
        ("B","confirm"), ("B","restart"), ("A","rescue")],1):
        selector = Selector(".", hashes)
        if n in (1,4):
            selector.stage()
        if event == "rescue":
            Path("state").write_bytes(b"torn")
        slot, ticket = selector.select(rescue=event=="rescue")
        assert slot == expected
        assert (ticket.attempt if ticket else 0) == [1,2,0,1,0,0][n-1]
        print("boot", n, slot, event)
        health = boot(n,slot,event if event in ("locked","home") else None)
        if event=="confirm":
            selector.confirm(ticket,**health)
        if event not in ("locked","home"):
            assert all(health.values()),health
        confirmed = selector.read().active if event!="rescue" else "unreadable"
        assert confirmed == ["A","A","A","B","B","unreadable"][n-1]
        writer.writerow([n,slot,ticket.attempt if ticket else 0,event,confirmed,1])
        output.flush()
print("M63 PASS")
