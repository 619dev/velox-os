"""Time the M20 guest's first TPM self-test and stop at NV readback."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import runpy
import shutil
import subprocess
import time

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m20/trial.py"))
GROUPS = [("max", 0), ("cortex-a57", 15), ("cortex-a57", 0), ("max", 15)]
SELFTEST = "80 01 00 00 00 0B 00 00 01 43 00"
REPLY = "SWTPM_IO_Write: length 10"
TIMEOUT = "tpm tpm0: Operation Timed out"
READY = "M620 NV read, hashing read-only vdb"
PROOF = Path("/proof")


def observe(cpu, gap, case, origin):
    label = f"{cpu}-{gap}-{case}"
    trace = Path("/tmp") / (label + ".log")
    cmd = trial["guest_command"](trace, case)
    cmd[cmd.index("-cpu")+1] = cpu
    start = time.monotonic_ns()
    guest = subprocess.Popen(cmd)
    request = response = None
    try:
        while guest.poll() is None:
            log = trace.read_text(errors="replace") if trace.exists() else ""
            now = time.monotonic_ns()
            if request is None and SELFTEST in log:
                request = now
            if request is not None and response is None:
                tail = log.split(SELFTEST, 1)[1]
                if TIMEOUT in tail or REPLY in tail:
                    response = now
            if TIMEOUT in log:
                outcome = "timeout"
                break
            if READY in log:
                outcome = "nv-read"
                break
            if (now - start > 240 * 10**9 or "SWTPM_IO_Write: Error" in log
                    or "Failed to start systemd-reboot.service" in log
                    or "Dependency failed for systemd-reboot.service" in log):
                raise RuntimeError(label + ": unexpected guest failure")
            time.sleep(.005 if response is None and "Starting velox-lab-proxy.service" in log else .05)
        else:
            raise RuntimeError(label + ": unexpected exit")
        if response is None:
            raise RuntimeError(label + ": missing self-test")
        guest.terminate()
        if guest.wait(timeout=20) != 0:
            raise RuntimeError(label + ": termination failed")
        print("M621", label, (start-origin)//10**6, (response-request)//10**6,
              (now-start)//10**6, outcome, flush=True)
    finally:
        if guest.poll() is None:
            guest.kill()
            guest.wait()
        if trace.exists():
            shutil.copyfile(trace, PROOF / trace.name)


if __name__ == "__main__":
    subprocess.run(["cp", "--sparse=always", "standard.raw", "changed.raw"], check=True)
    trial["change_last_byte"](Path("changed.raw"))
    with ThreadPoolExecutor(max_workers=2) as pool:
        for cpu, gap in GROUPS:
            origin = time.monotonic_ns()
            first = pool.submit(observe, cpu, gap, "standard", origin)
            time.sleep(gap)
            second = pool.submit(observe, cpu, gap, "changed", origin)
            first.result()
            second.result()
