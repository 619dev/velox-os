"""Exercise the guest resource manager with and without a second TPM source."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import runpy
import subprocess
import time

lab = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m17/matrix.py"))


def run(case):
    trace = Path("/proof") / (case + ".log")
    capture = "/proof/port.bin" if case == "ambiguous" else None
    cmd = lab["guest_command"](trace, None, root="experiment.raw", capture=capture)
    guest = subprocess.Popen(cmd)
    try:
        deadline = time.monotonic() + 240
        while guest.poll() is None:
            log = trace.read_text(errors="replace") if trace.exists() else ""
            if lab["FAIL"] in log:
                if case != "ambiguous":
                    raise RuntimeError("direct check failed")
                time.sleep(10)
                if guest.poll() is not None:
                    raise RuntimeError("unexpected exit")
                guest.terminate()
                break
            if time.monotonic() >= deadline or "Dependency failed for systemd-reboot.service" in log:
                raise RuntimeError(case + ": reboot service unavailable")
            time.sleep(.5)
        if guest.wait(timeout=30) != 0:
            raise RuntimeError(case + ": unexpected QEMU status")
        lab["verify"]("healthy" if case == "direct" else "stale", trace.read_text(errors="replace"))
        print("direct reset" if case == "direct" else "ambiguous blocked 10s", flush=True)
    finally:
        if guest.poll() is None:
            guest.kill()
            guest.wait()


if __name__ == "__main__":
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(run, ("direct", "ambiguous")))
