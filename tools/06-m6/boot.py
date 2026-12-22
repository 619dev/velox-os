"""Boot each repaired slot using the generated extlinux kernel arguments."""
import json
from pathlib import Path
import socket
import subprocess
import time

from board import fixture, extlinux
from repair import repair, pin
from selector import State, Selector

proof = Path("/proof")


def shutdown():
    with socket.socket(socket.AF_UNIX) as q:
        q.settimeout(10)
        q.connect("control")
        with q.makefile("rb") as stream:
            assert "QMP" in json.loads(stream.readline())
            for command in ("qmp_capabilities", "system_powerdown"):
                q.sendall(json.dumps({"execute": command}).encode() + b"\n")
                while "event" in (reply := json.loads(stream.readline())):
                    pass
                assert "return" in reply


def boot(slot, config, part):
    log = proof / f"{slot}.log"
    Path("control").unlink(missing_ok=True)
    args = """qemu-system-aarch64 -nodefaults -no-reboot -machine virt-9.2,gic-version=3
    -accel tcg -cpu cortex-a57 -smp 2 -m 3072 -nic none -monitor none -display none
    -qmp unix:control,server=on,wait=off -device virtio-gpu-pci,xres=720,yres=1440
    -device virtio-keyboard-pci -device virtio-tablet-pci -device virtio-multitouch-pci,id=panel
    -kernel /a/Image -initrd /a/initrd.img
    -drive if=none,id=root,file=gpt.raw,format=raw,snapshot=on -device virtio-blk-pci,drive=root
    -drive if=none,id=data,file=/source,format=raw,snapshot=on
    -device virtio-blk-pci,drive=data,serial=velox-data""".split()
    args += ["-serial", f"file:{log}", "-append", config.split("APPEND ")[1].strip()]
    log.touch()
    p = subprocess.Popen(args)
    try:
        deadline = time.monotonic() + 180
        while p.poll() is None and time.monotonic() < deadline:
            raw = log.read_bytes()
            if b"desktop page=Locked" in raw and b"V4 ready volume=" in raw:
                break
            time.sleep(.5)
        else:
            raise TimeoutError(slot)
        shutdown()
        assert p.wait(timeout=100) == 0
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    raw = log.read_text(errors="replace")
    assert f"EXT4-fs (vda{part}): mounted filesystem" in raw
    assert "reboot: Power down" in raw and "EXT4-fs error" not in raw
    print(slot, "checkpoint repaired, GPT root", part, "volume ready, locked, powered down")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    images = {"A": Path("/a/root.raw"), "B": Path("/lab/root.raw")}
    hashes = {}
    for slot, image in images.items():
        lines = (Path("/baseline") / (image.parent.name + ".sha256")).read_text().splitlines()
        hashes[slot], = [line.split()[0] for line in lines if line.endswith("  root.raw")]
        Path(slot + ".raw").symlink_to(image)
    ids = fixture(images)
    Path("checkpoint").mkdir()
    selector = Selector(".", hashes)
    for part, slot in enumerate(images, 1):
        selector.save(State(slot))
        trusted = pin(selector)
        Selector("checkpoint", hashes).save(State(slot))
        Path("state").write_bytes(b"torn")
        repair(selector, "checkpoint", trusted)
        chosen, receipt = selector.select()
        assert chosen == slot and receipt is None
        config = extlinux(chosen, ids)
        (proof / f"{slot}.conf").write_text(config)
        boot(chosen, config, part)
