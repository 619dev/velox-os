"""Exercise the M0 machine and serial path, without a guest root filesystem."""
import gzip
import json
from pathlib import Path
import socket
import subprocess
import time

kernel = next(Path("/boot").glob("vmlinuz-*")).read_bytes()
if kernel.startswith(b"\x1f\x8b"):
    kernel = gzip.decompress(kernel)
if kernel[56:60] != b"ARM\x64":
    raise ValueError("Expected uncompressed ARM64 Image")
Path("Image").write_bytes(kernel)

args = [
    "qemu-system-aarch64", "-nodefaults", "-no-reboot",
    "-machine", "virt-9.2,gic-version=3", "-accel", "tcg",
    "-cpu", "cortex-a57", "-smp", "2", "-m", "3072", "-nic", "none",
    "-drive", "if=none,id=root,file=probe.raw,format=raw",
    "-device", "virtio-blk-pci,drive=root", "-device", "virtio-gpu-pci",
    "-device", "virtio-keyboard-pci", "-device", "virtio-tablet-pci",
    "-vnc", "unix:display.sock", "-serial", "file:serial.log",
    "-kernel", "Image", "-append", "console=ttyAMA0,115200 rootwait root=/dev/vda",
    "-qmp", "stdio", "-S",
]

with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as vm:
    def command(name):
        vm.stdin.write(json.dumps({"execute": name}).encode() + b"\n")
        vm.stdin.flush()
        while True:
            reply = json.loads(vm.stdout.readline())
            if "error" in reply:
                raise RuntimeError(reply)
            if "return" in reply:
                return reply["return"]

    try:
        if "QMP" not in json.loads(vm.stdout.readline()):
            raise RuntimeError("Missing QMP greeting")
        command("qmp_capabilities")
        if len(command("query-cpus-fast")) != 2:
            raise RuntimeError("CPU count mismatch")
        with socket.socket(socket.AF_UNIX) as viewer:
            viewer.connect("display.sock")
            if not viewer.recv(12).startswith(b"RFB "):
                raise RuntimeError("VNC handshake failed")
        command("cont")
        for _ in range(300):
            log = Path("serial.log").read_text(errors="replace")
            if "Linux version" in log and "Machine model:" in log:
                print(next(line for line in log.splitlines() if "Linux version" in line))
                break
            time.sleep(0.1)
        else:
            raise RuntimeError(log[-1200:])
        command("quit")
        if vm.wait(timeout=5):
            raise RuntimeError("Abnormal QEMU exit")
        print("PASS: TCG virt-9.2, QMP, VNC, ARM64 kernel, PL011")
    finally:
        if vm.poll() is None:
            vm.kill()
