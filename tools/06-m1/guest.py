"""A disposable diagnostic guest. No real suspend or battery writes."""
import os
from pathlib import Path
import subprocess
import time


def measure():
    root = Path(f"/proc/{child.pid}")
    ticks = sum(map(int, (root / "stat").read_text().split()[13:15]))
    pss = next(int(row.split()[1]) for row in (root / "smaps_rollup").read_text().splitlines()
               if row.startswith("Pss:"))
    return len(list((root / "fd").iterdir())), ticks, pss


def send(event, expected):
    child.stdin.write(event + "\n")
    child.stdin.flush()
    state, age, held = child.stdout.readline().split()
    fds, _, _ = measure()
    assert state == expected and int(held) == (state == "Ready"), (event, state, expected)
    assert fds == 3 + int(held), fds
    if state == "Stale":
        assert int(age) > 30000
    print("M61 event", event, state, age, fds, flush=True)


def spawn():
    return subprocess.Popen(["/policy"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def service_pid():
    return int(subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value",
                                        "velox-device@battery.service"]))


def rtc_freeze():
    # Only reached in the instrumented ARM virt guest with its control port open.
    if not Path("/proc/device-tree/compatible").read_bytes().startswith(b"linux,dummy-virt"):
        raise RuntimeError("expected QEMU virt")
    rtc = Path("/sys/class/rtc/rtc0")
    alarm = rtc / "wakealarm"
    if not alarm.exists() or "freeze" not in Path("/sys/power/state").read_text().split():
        raise RuntimeError("RTC alarm or kernel freeze unavailable")
    wake = rtc / "device/power/wakeup"
    if wake.exists():
        wake.write_text("enabled")
    alarm.write_text("0")
    success = Path("/sys/power/suspend_stats/success")
    count = int(success.read_text())
    alarm.write_text("+10")
    print("M61 rtc armed", flush=True)
    started = time.clock_gettime(time.CLOCK_BOOTTIME)
    monotonic = time.monotonic()
    Path("/sys/power/state").write_text("freeze")
    elapsed = time.clock_gettime(time.CLOCK_BOOTTIME) - started
    suspended = elapsed - (time.monotonic() - monotonic)
    print("M61 rtc resumed_ms", round(elapsed * 1000), round(suspended * 1000), flush=True)
    alarm.write_text("0")
    delta = int(success.read_text()) - count
    irq = Path("/sys/power/pm_wakeup_irq").read_text().strip()
    source = next(row for row in Path("/proc/interrupts").read_text().splitlines()
                  if row.strip().startswith(irq + ":"))
    print("M61 rtc wake", delta, source.strip(), flush=True)
    assert 4 < elapsed < 45 and delta == 1
    assert "rtc" in source.lower() or "pl031" in source.lower()


def sync(token):
    print("M61 wait", token, flush=True)
    assert os.read(port, 1) == token.encode()


if not __debug__ or "systemd.wants=m1.service" not in Path("/proc/cmdline").read_text().split():
    raise RuntimeError("requires the disposable guest with assertions enabled")
subprocess.run(["modprobe", "virtio_console"], check=True)
for _ in range(100):
    ports = [p.parent.name for p in Path("/sys/class/virtio-ports").glob("*/name")
             if p.read_text().strip() == "org.velox.m1"]
    if len(ports) == 1 and Path("/dev", ports[0]).exists():
        break
    time.sleep(.1)
port = os.open(Path("/dev", ports[0]), os.O_RDWR)
print("M61 kernel_sleep", Path("/sys/power/state").read_text().strip(), flush=True)
child = spawn()
send("online", "Locked")
sync("H")
send("unlock", "Absent")
send("absent", "Absent")
send("unknown", "Unknown")
send("online", "Ready")
send("offline", "Unplugged")
send("low", "LowCharge")
send("online", "Ready")
sync("L")
send("lock", "Locked")
child.kill()
child.wait()
child = spawn()
send("tick", "Locked")
send("online", "Locked")
send("sleep", "Sleeping")
if "velox.m1=rtc" in Path("/proc/cmdline").read_text().split():
    for _ in range(3):
        rtc_freeze()
send("wake", "Locked")
sync("U")
send("unlock", "Absent")
send("online", "Ready")
old = service_pid()
subprocess.run(["systemctl", "restart", "velox-device@battery.service"], check=True)
new = service_pid()
assert old > 0 and new > 0 and old != new
send("restart", "Absent")
print("M61 battery_restart verified", flush=True)
send("online", "Ready")
child.kill()
child.wait()
child = spawn()
send("tick", "Locked")
sync("R")
send("unlock", "Absent")
send("online", "Ready")
time.sleep(32)
assert measure()[0] == 3  # timer must close the lease before the next request
send("tick", "Stale")
before = measure()
time.sleep(15)
after = measure()
print("M61 idle", os.sysconf("SC_CLK_TCK"), before[2], after[2], after[1] - before[1], flush=True)
assert before[0] == after[0] == 3
child.stdin.close()
assert child.wait(timeout=5) == 0
print("M61 complete", flush=True)
