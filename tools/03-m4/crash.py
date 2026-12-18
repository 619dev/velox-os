"""Kill the emulator itself, never signal a guest application."""

import subprocess as sp
import sys
import time
import re
from pathlib import Path

disk = Path("/proof") / sys.argv[1]
logs = disk / sys.argv[2]
logs.mkdir()


def boot(name, action, version=0, fault="none"):
    log = logs / (name + ".log")
    with log.open("wb") as output:
        proc = sp.Popen(
            [
                "qemu-system-aarch64",
                "-nodefaults",
                "-no-reboot",
                "-machine",
                "virt-9.2,gic-version=3",
                "-cpu",
                "cortex-a57",
                "-accel",
                "tcg",
                "-m",
                "1024",
                "-nic",
                "none",
                "-display",
                "none",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-kernel",
                "/src/out/03m2/Image",
                "-initrd",
                "/work/init.cpio",
                "-drive",
                f"if=none,id=p,format=raw,file={disk}/data.raw",
                "-device",
                "virtio-blk-device,drive=p",
                "-drive",
                "if=none,id=q,readonly=on,format=raw,file=/work/media.raw",
                "-device",
                "virtio-blk-device,drive=q",
                "-append",
                f"console=ttyAMA0 quiet panic=1 action={action} fault={fault} version={version}",
            ],
            stdout=output,
            stderr=sp.STDOUT,
        )
        try:
            start = time.monotonic()
            while proc.poll() is None:
                s = log.read_text(errors="replace")
                if fault != "none" and f"V4 CUT {fault}\n" in s:
                    proc.kill()
                    assert proc.wait() == -9
                    print(name, "SIGKILL", fault, flush=True)
                    return
                if time.monotonic() - start > 100:
                    raise TimeoutError(name)
                time.sleep(0.015)
            s = log.read_text(errors="replace")
            assert (
                fault == "none"
                and proc.returncode == 0
                and "V4 DONE" in s
                and "panic" not in s.lower()
            ), s[-700:]
            if action == "cycles":
                assert s.count("reinstall PASS") == 10
                print("CYCLES PASS", flush=True)
            else:
                check = re.search(
                    r"V4 CHECK volume=(\S+) seq=(\d+) version=(\d+) PASS", s
                )
                assert check and int(check[3]) == version
                print(name, check[0], flush=True)
                return check.groups()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


boot("cycles", "cycles")
for phase in [
    "unpack",
    "before-pointer",
    "after-pointer",
    "migration",
    "before-commit",
    "after-commit",
    "cleanup",
    "uninstall",
]:
    for i in range(1, 6):
        tag = f"{phase}-{i}"
        v = (
            0
            if phase == "uninstall"
            else 2
            if phase in ("after-commit", "cleanup")
            else 1
        )
        boot(tag, phase, fault=phase)
        assert boot(tag + "-recover", "check", v) == boot(tag + "-again", "check", v)
sp.run(["e2fsck", "-fn", disk / "data.raw"], check=True)
print("V4 CRASH PASS")
