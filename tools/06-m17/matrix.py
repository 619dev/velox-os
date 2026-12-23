"""Exercise the unmodified guest with synthetic public property responses."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import struct
import subprocess
import time

CASES = {
    "healthy": ["zero", "zero"],
    "stale": ["zero", "replay"],
    "policy": ["zero", "changed"],
    "malformed": ["bad"],
    "silent": ["silence"],
    "relapse": ["locked", "zero", "residual", "zero", "zero"],
}
FAIL = "Failed to start systemd-reboot.service"
DONE = "Finished systemd-reboot.service"
RESET = "reboot: Restarting system"
START = "Starting systemd-reboot.service"


def packet(kind):
    values = {0: 512 if kind == "locked" else 0, 14: int(kind == "residual"),
              15: 4 if kind == "changed" else 3, 16: 1000}
    header = struct.pack(">HIIBII", 0x8001, 154 if kind == "bad" else 155, 0, 1, 6, 17)
    return header + b"".join(struct.pack(">II", 512+i, values.get(i, 0)) for i in range(17))


def guest_command(trace, path, *, allow_reset=False, root="standard.raw", capture=None):
    if path is not None and capture is not None:
        raise ValueError("choose one serial backend")
    port = []
    if path is not None or capture is not None:
        backend = f"socket,id=status,path={path}" if path is not None else f"file,id=status,path={capture}"
        port = ["-device", "virtio-serial-pci", "-chardev", backend, "-device",
                "virtserialport,chardev=status,name=org.velox.tpm-status"]
    command = [
        "qemu-system-aarch64", "-nodefaults", "-machine", "virt-9.2,gic-version=3",
        "-accel", "tcg", "-cpu", "cortex-a57", "-smp", "2", "-m", "2048", "-nic", "none",
        "-monitor", "none", "-display", "none", "-kernel", "Image", "-initrd", "initrd.img",
        "-serial", f"file:{trace}", "-drive", f"if=none,id=root,file={root},format=raw,snapshot=on",
        "-device", "virtio-blk-pci,drive=root", *port, "-append",
        "console=ttyAMA0 root=/dev/vda rootfstype=ext4 ro rootwait systemd.log_target=kmsg "
        "velox.tpm=required systemd.unit=kernel-command-line.target systemd.run=/usr/bin/true "
        "systemd.run_success_action=reboot",
    ]
    if not allow_reset:
        command.insert(1, "-no-reboot")
    return command


def run(case):
    trace = Path("/proof") / (case + ".log")
    path = "/tmp/" + case
    command = guest_command(trace, path)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(path)
        server.listen(1)
        server.settimeout(30)
        guest = subprocess.Popen(command)
        try:
            with server.accept()[0] as channel:
                channel.settimeout(240)
                seen = []
                for kind in CASES[case]:
                    nonce = channel.recv(16, socket.MSG_WAITALL)
                    if len(nonce) != 16 or nonce in seen:
                        raise ValueError(case + ": missing or repeated nonce")
                    seen.append(nonce)
                    print(case, kind, flush=True)
                    if kind != "silence":
                        channel.sendall((seen[0] if kind == "replay" else nonce) + packet(kind))
                    channel.settimeout(60)
                blocked = case not in ("healthy", "relapse")
                if blocked:
                    deadline = time.monotonic() + 90
                    while FAIL not in trace.read_text(errors="replace"):
                        if guest.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError(case + ": expected failed reboot job")
                        time.sleep(0.5)
                    time.sleep(10)
                    if guest.poll() is not None:
                        raise RuntimeError(case + ": unexpected exit")
                    guest.terminate()
                if guest.wait(timeout=90) != 0 or channel.recv(1):
                    raise RuntimeError(case + ": unexpected exit or additional query")
                verify(case, trace.read_text(errors="replace"))
                print(case, "blocked" if blocked else "rebooted", flush=True)
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait()


def verify(case, trace):
    success = case in ("healthy", "relapse")
    events = ["velox.tpm=required", START, DONE, RESET] if success else ["velox.tpm=required", START, FAIL]
    if any(trace.count(event) != 1 for event in [START, *events[2:]]) or any(
            event in trace for event in ([FAIL] if success else [DONE, RESET])):
        raise ValueError(case + ": inconsistent reboot trace")
    positions = [trace.index(event) for event in events]
    if positions != sorted(positions):
        raise ValueError(case + ": unordered reboot trace")


if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(run, CASES))
