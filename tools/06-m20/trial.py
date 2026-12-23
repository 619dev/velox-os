"""Run independent snapshots with an intact or single-byte-modified second disk."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import runpy
import subprocess
import time

lab = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m17/matrix.py"))


def run(case):
    trace = Path("/proof") / (case + ".log")
    cmd = lab["guest_command"](trace, None, root="experiment.raw")
    pos = cmd.index("-append")
    cmd[pos:pos] = ["-drive", f"if=none,id=candidate,file={case}.raw,format=raw,readonly=on",
                    "-device", "virtio-blk-pci,drive=candidate"]
    guest = subprocess.Popen(cmd)
    try:
        deadline = time.monotonic() + 900
        while guest.poll() is None:
            log = trace.read_text(errors="replace") if trace.exists() else ""
            if "tpm tpm0: Operation Timed out" in log or "SWTPM_IO_Write: Error" in log:
                raise RuntimeError(case + ": TPM transport failed")
            if lab["FAIL"] in log:
                if case != "changed" or "M620 8589934592 bytes mismatch" not in log:
                    raise RuntimeError(case + ": unexpected service failure")
                time.sleep(10)
                if guest.poll() is not None:
                    raise RuntimeError("unexpected exit")
                guest.terminate()
                break
            if time.monotonic() >= deadline or "Dependency failed for systemd-reboot.service" in log:
                raise RuntimeError(case + ": reboot service unavailable")
            time.sleep(1)
        if guest.wait(timeout=30) != 0:
            raise RuntimeError(case + ": unexpected QEMU status")
        lab["verify"]("healthy" if case == "standard" else "stale", trace.read_text(errors="replace"))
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


if __name__ == "__main__":
    subprocess.run(["cp", "--sparse=always", "standard.raw", "changed.raw"], check=True)
    change_last_byte(Path("changed.raw"))
    print("changed final byte xor 1", flush=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        standard = pool.submit(run, "standard")
        time.sleep(15)
        if standard.done():
            standard.result()
        changed = pool.submit(run, "changed")
        standard.result()
        changed.result()
