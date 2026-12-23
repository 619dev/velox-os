"""Run independent snapshots with an intact or single-byte-modified second disk."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import runpy
import subprocess
from threading import Event
import time

lab = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m17/matrix.py"))


def guest_command(trace, case):
    cmd = lab["guest_command"](trace, None, root="experiment.raw")
    pos = cmd.index("-append")
    cmd[pos:pos] = ["-drive", f"if=none,id=candidate,file={case}.raw,format=raw,readonly=on",
                    "-device", "virtio-blk-pci,drive=candidate"]
    return cmd


def run(case, stop, *, cpu="cortex-a57", folder=Path("/proof"), observe=None):
    trace = folder / (case + ".log")
    cmd = guest_command(trace, case)
    cmd[cmd.index("-cpu")+1] = cpu
    guest = subprocess.Popen(cmd)
    try:
        deadline = time.monotonic() + 900
        while guest.poll() is None:
            if stop.is_set():
                return
            log = trace.read_text(errors="replace") if trace.exists() else ""
            if "tpm tpm0: Operation Timed out" in log or "SWTPM_IO_Write: Error" in log:
                raise RuntimeError(case + ": TPM transport failed")
            if observe is not None and observe(log):
                observe = None
            if lab["FAIL"] in log:
                if case != "changed" or "M620 8589934592 bytes mismatch" not in log:
                    raise RuntimeError(case + ": unexpected service failure")
                if stop.wait(10):
                    return
                if guest.poll() is not None:
                    raise RuntimeError("unexpected exit")
                guest.terminate()
                break
            if time.monotonic() >= deadline or "Dependency failed for systemd-reboot.service" in log:
                raise RuntimeError(case + ": reboot service unavailable")
            stop.wait(1)
        if guest.wait(timeout=30) != 0:
            raise RuntimeError(case + ": unexpected QEMU status")
        log = trace.read_text(errors="replace")
        if observe is not None and not observe(log):
            raise RuntimeError(case + ": missing NV readback")
        lab["verify"]("healthy" if case == "standard" else "stale", log)
        print("standard reset" if case == "standard" else "changed blocked 10s", flush=True)
    finally:
        if guest.poll() is None:
            guest.kill()
            guest.wait()


def change_last_byte(path):
    with path.open("r+b") as disk:
        disk.seek(-1, 2)
        value = disk.read(1)[0]
        disk.seek(-1, 2)
        disk.write(bytes([value ^ 1]))


def run_pair(worker=run, gap=15):
    """Keep the original failure and promptly reap the other snapshot on error."""
    stop = Event()
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(worker, "standard", stop)
        try:
            # Wake immediately if the first boot fails during the stagger.
            ready = Event()
            first.add_done_callback(lambda _: ready.set())
            if ready.wait(gap):
                first.result()
            second = pool.submit(worker, "changed", stop)
            for future in as_completed((first, second)):
                future.result()
        finally:
            stop.set()


if __name__ == "__main__":
    subprocess.run(["cp", "--sparse=always", "standard.raw", "changed.raw"], check=True)
    change_last_byte(Path("changed.raw"))
    print("changed final byte xor 1", flush=True)
    run_pair()
