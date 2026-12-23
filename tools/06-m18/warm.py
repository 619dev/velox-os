"""Keep one guest and one status connection alive across two kernel resets."""
from pathlib import Path
import runpy
import socket
import subprocess
import time

lab = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m17/matrix.py"))
BOOT = "Booting Linux on physical CPU"
STEPS = (("zero", "zero"), ("residual", "zero", "zero"), ("zero", "previous"))


def serve(channel, trace):
    seen = set()
    previous = None
    for boot, steps in enumerate(STEPS, 1):
        for index, step in enumerate(steps):
            channel.settimeout(240 if index == 0 else 60)
            nonce = channel.recv(16, socket.MSG_WAITALL)
            if len(nonce) != 16 or nonce in seen:
                raise ValueError("missing or repeated nonce")
            seen.add(nonce)
            log = trace.read_text(errors="replace")
            if (log.count(BOOT) != boot or log.count(lab["START"]) != boot
                    or log.count(lab["RESET"]) != boot - 1):
                raise ValueError("query outside expected boot")
            if step == "previous":
                response = previous
            else:
                response = nonce + lab["packet"](step)
            channel.sendall(response)
            print(boot, step, flush=True)
        previous = response


def run():
    trace = Path("/proof/serial.log")
    path = "/tmp/status"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(path)
        server.listen(1)
        server.settimeout(30)
        guest = subprocess.Popen(lab["guest_command"](trace, path, allow_reset=True))
        try:
            with server.accept()[0] as channel:
                serve(channel, trace)
                deadline = time.monotonic() + 60
                while lab["FAIL"] not in trace.read_text(errors="replace"):
                    if guest.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("expected blocked reboot")
                    time.sleep(0.5)
                time.sleep(10)
                if guest.poll() is not None:
                    raise RuntimeError("unexpected guest exit")
                guest.terminate()
                if guest.wait(timeout=30) != 0 or channel.recv(1):
                    raise RuntimeError("unexpected guest exit or extra query")
                print("blocked after replay, observed 10s", flush=True)
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait()


if __name__ == "__main__":
    run()
