"""Offline black-box acceptance for a single, freshly extracted bundle."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time

proof = Path("/proof")
serial = Path("/work/serial.log")
mode = os.environ["CASE"]
disk = Path("velox-0.1-arm64.raw")
boot = Path("boot")
qmp = Path("/work/control.sock")
os.environ.update(VELOX_QMP=str(qmp), STAGE="m6")
times = {}
events = []
markers = {
    "kernel": b"Linux version 6.12.122+deb13-arm64",
    "root": b"EXT4-fs (vda): mounted filesystem",
    "protected": b"M3 protected output",
    "shutdown": b"reboot: Power down",
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def log():
    return serial.read_text(errors="replace")


def elapsed():
    return round(time.monotonic() - start, 3)


def record():
    with serial.open("wb", buffering=0) as output:
        for line in vm.stdout:
            output.write(line)
            for name, token in markers.items():
                if token in line:
                    times.setdefault(name, elapsed())


def interact():
    global display
    while not qmp.exists():
        require(vm.poll() is None and elapsed() < 120, "QMP startup")
        time.sleep(0.1)
    while "desktop page=Locked" not in log():
        require(vm.poll() is None and elapsed() < 295, "lock startup")
        time.sleep(0.1)
    import display
    times["lock"] = elapsed()
    require(times["lock"] < 300, "lock deadline")
    require(display.command("query-status")["running"], "QMP state")
    require(len(display.command("query-cpus-fast")) == 2, "CPU count")
    print(display.command("query-version"))

    def key(code):
        events.append([elapsed(), "key", code])
        display.key(code)

    def click(x, y):
        events.append([elapsed(), "click", x, y])
        display.click(x, y)

    def act(code, x, y):
        if mode == "pointer":
            click(x, y)
        else:
            key(code)

    capture = display.capture
    act("ret", 360, 1268)
    home = capture("home", 360, 1170, "ffffff")
    times["interactive"] = elapsed()
    if mode == "missing":
        key("ret")
        limit = time.monotonic() + 10
        while "desktop launch failed: missing counter" not in log():
            require(time.monotonic() < limit, "missing client not diagnosed")
            time.sleep(0.1)
        notice = capture("unavailable", 360, 1170, "ffffff")
        area = slice(1080*720*3, 1130*720*3)
        require(notice[area] != home[area], "no error text")
        click(278, 1226)
        capture("responsive", 360, 1170, "1b222a")
        require("M4 connected" not in log(), "unexpected client")
    else:
        for n in (1, 2):
            act("ret", 114, 1226)
            capture(f"zero{n}", 360, 348, "475569", digit="ffffff")
            act("ret", 360, 1050)
            capture(f"one{n}", 360, 348, "005bb8", digit="15202b")
            act("esc", 360, 1200)
            capture(f"back{n}", 114, 1165, "005bb8")
        times["B5"] = round(elapsed() - times["lock"], 3)
        require(times["B5"] < 60, "interaction deadline")
    # F12 is a harness signal after the full user path has finished.
    display.key("f12")
    require(vm.wait(timeout=70) == 0, "shutdown failed")
    recorder.join()
    data = log()
    for token in ("VELOX-M1 root=/dev/vda ext4 rw", "write=ok", "arch=aarch64",
                  "pid1=/usr/lib/systemd/systemd", "VELOX-M6 PASS B3", "VELOX-M3 PASS B4",
                  "VELOX-M1 PASS", "All filesystems unmounted", "reboot: Power down"):
        require(token in data, token)
    require(set(markers) <= times.keys(), "incomplete timestamps")
    require(re.search(r"EXT4-fs \(vda\): mounted filesystem .* ro ", data), "initial RO")
    require(re.search(r"EXT4-fs \(vda\): re-mounted .* r/w", data), "root RW")
    require(not re.search("Kernel panic|Failed to start|Emergency Mode|VELOX-M[1-6] FAIL|timed out stopping", data), "guest failure")
    for service in ("desktop", "display", "session"):
        require(f"unit=velox-{service} restarts=0" in data, service)
    if mode != "missing":
        pids = re.findall(r"M4 connected uid=61005 pid=(\d+)", data)
        require(len(pids) == len(set(pids)) == 2, "client identity")
        for pid in pids:
            for marker in ("count=0", "count=1", "closed"):
                require(f"M4 {marker} pid={pid}" in data, marker)
        require(data.count("M4 ack serial=") == 2, "window configuration")
        require(data.count("desktop focus=launcher") == 2, "launcher focus")
        require("foreground=none process=gone" in data, "exit")
        require(re.findall(r"M4 focus=(\w+)", data) == ["desktop", "counter"]*2 + ["desktop"], "focus sequence")


def save_state():
    if vm.poll() is None:
        (proof / "process.txt").write_text(Path(f"/proc/{vm.pid}/status").read_text())
        if display:
            try:
                display.command("screendump", filename="/proof/final.png", format="png")
            except Exception as err:
                print(err)
        vm.terminate()
        try:
            vm.wait(timeout=8)
        except subprocess.TimeoutExpired:
            vm.kill()
            vm.wait()


subprocess.run(["sha256sum", "-c", "SHA256SUMS"], check=True, stdout=subprocess.DEVNULL)
if mode in ("missing", "bad-root"):
    # Only mutate the disposable guest copy. Keep the original manifest as evidence.
    shutil.copy("SHA256SUMS", proof / "original.sha256")
    if mode == "missing":
        subprocess.run(["debugfs", "-w", "-R", "rm /usr/lib/velox/counter", str(disk)], check=True)
    else:
        boot.write_text(boot.read_text().replace("root=/dev/vda ", "root=/dev/vdz "))
    subprocess.run(["bash", "-ec", "sha256sum $(awk '{print $2}' SHA256SUMS) > new.sums; mv new.sums SHA256SUMS"], check=True)
shutil.copy("SHA256SUMS", proof / "tested.sha256")
shutil.copy(boot, proof / "boot.txt")
display = None
start = time.monotonic()
vm = subprocess.Popen(["./boot", "--verify"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
recorder = threading.Thread(target=record)
recorder.start()
try:
    if mode == "bad-root":
        try:
            vm.wait(timeout=65)
            raise RuntimeError("expected rootwait timeout")
        except subprocess.TimeoutExpired:
            save_state()
            recorder.join()
            require("root=/dev/vdz" in log() and "kernel" in times and "root" not in times
                    and "VELOX-M1 root=" not in log(), "unexpected B2")
            print("watchdog stopped bad root before B2")
    else:
        interact()
    subprocess.run(["sha256sum", "-c", "SHA256SUMS"], check=True, stdout=subprocess.DEVNULL)
    print("PASS", mode, times)
finally:
    save_state()
    recorder.join()
    shutil.copy(serial, proof / "serial.log")
    (proof / "result.json").write_text(json.dumps(dict(mode=mode, times=times, events=events,
                                                        exit=vm.returncode), indent=2))
