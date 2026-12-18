"""Kill the emulator itself, never signal a guest application."""

import subprocess as sp
import sys
import time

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
                    assert f"V5 recovery seq={version} one-blob PASS" in s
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
            assert f"V5 {action} PASS" in s
            if action == "v5-tests":
                assert s.count("isolation retry conflict PASS") == 10
            if action == "v5-check":
                assert f"V5 recovery seq={version} one-blob PASS" in s
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


if sys.argv[2] == "services":
    boot("services", "v5-services")
    print("V5 services PASS")
    sys.exit()
boot("policy", "v5-tests")
boot("seed", "v5-seed")
n = 1
for phase in ("copy", "blob", "index", "committed", "before-reply", "after-reply"):
    for i in range(10):
        boot(f"{phase}-{i}", "v5-write", n, phase)
        if phase in ("committed", "before-reply", "after-reply"):
            n += 1
boot("last", "v5-check", n)
sp.run(["e2fsck", "-fn", disk / "data.raw"], check=True)
print("V5 60 cuts recovered seq", n, "PASS")
