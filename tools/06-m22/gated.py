"""Start a second full-disk trial only after verifying the first guest's TPM trace."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import runpy
import subprocess
from threading import Event
import time

records = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m21/records21.py"))
trial = records["timing"]["trial"]
nv = records["nv"]
CPUS = ("max", "cortex-a57")


def verified(log, pin):
    if (records["timing"]["TIMEOUT"] in log or "SWTPM_IO_Write: Error" in log
            or "Dependency failed for systemd-reboot.service" in log):
        raise ValueError("TPM startup failed")
    if nv["READ"] not in log:
        return False
    # The final disk result may already be present if the observer was delayed.
    end = log.index(nv["READ"]) + len(nv["READ"])
    records["check_trace"](log[:end], "nv-read", pin)
    return True


def pair(cpu, folder, pin, worker=trial["run"], timeout=240):
    ready, stop, wake = Event(), Event(), Event()
    origin = time.monotonic_ns()

    def event(case, action):
        elapsed = (time.monotonic_ns() - origin) // 1_000_000
        print("M622", cpu, case, action, elapsed, flush=True)

    def launch(case):
        def observe(log):
            if time.monotonic_ns() - started > timeout * 1_000_000_000:
                raise TimeoutError(case + ": NV readback deadline")
            if not verified(log, pin):
                return False
            event(case, "nv-verified")
            if case == "standard":
                ready.set()
                wake.set()
            return True

        started = time.monotonic_ns()
        event(case, "launch")
        worker(case, stop, cpu=cpu, folder=folder, observe=observe)
        if not stop.is_set():
            event(case, "finished")

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(launch, "standard")
        first.add_done_callback(lambda _: wake.set())
        try:
            if not wake.wait(timeout):
                raise TimeoutError("standard: NV readback deadline")
            if first.done():
                first.result()
            if not ready.is_set():
                raise RuntimeError("first guest ended without verified NV")
            second = pool.submit(launch, "changed")
            for future in as_completed((first, second)):
                future.result()
        finally:
            stop.set()


if __name__ == "__main__":
    pin = bytes.fromhex(Path("/baseline").read_text().split()[0])
    subprocess.run(["cp", "--sparse=always", "standard.raw", "changed.raw"], check=True)
    trial["change_last_byte"](Path("changed.raw"))
    print("changed final byte xor 1", flush=True)
    for cpu in CPUS:
        folder = Path("/proof") / cpu
        folder.mkdir()
        pair(cpu, folder, pin)
        print("M622", cpu, "complete", flush=True)
