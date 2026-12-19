"""Check both QEMU serial logs before extracting the public M3 evidence."""
import hashlib
import re
from pathlib import Path

out = Path("out/04m3")
kernel, duration, build = [
    (out / (name + ".log")).read_text(errors="replace")
    for name in ("kernel", "duration", "build")
]
if not __debug__:
    raise RuntimeError("run without -O to enable assertions")
for log in (kernel, duration):
    assert "reboot: Power down" in log
    assert not re.search("panicked at|Kernel panic|Watchdog timeout", log)
for marker in ("normal absent and peripheral filter", "D-Bus", "contract", "kernel"):
    assert "HAL " + marker + " PASS" in kernel
assert "POWER_SUPPLY_CAPACITY=61" in kernel and "POWER_SUPPLY_SCOPE=Device" in kernel
levels = re.findall(r"HAL battery source=Linux generation=(\d+) percent=(\d+) ", kernel)
assert levels == [(str(1 + i * 2), str(v)) for i, v in enumerate([61, *range(1, 31)])]
assert re.findall(r"HAL hotplug round=(\d+)", kernel) == [str(i) for i in range(1,31)]
missing = re.findall(r"HAL capability key=battery source= status=Absent generation=(\d+)", kernel)
assert missing == ["0", "0", *[str(i * 2) for i in range(1,31)]]
assert "HAL capability key=sensor source= status=Absent generation=0" in kernel
assert "HAL battery source=Controlled" in kernel
assert "HAL battery vectors=40" in kernel
assert "HAL axes faces=6 mounts=6 vectors=36 invalid=9 PASS" in kernel
for source in ("Linux", "Controlled"):
    for i in range(1, 31):
        assert f"HAL cycle source={source} iteration={i} generation={1+4*i} old=0" in kernel
assert "HAL duration PASS" in duration
for minute in range(1, 11):
    assert f"HAL minute={minute} counts={[minute*h*60 for h in (10,25,50)]}" in duration
for rate in (10, 25, 50):
    frames = rate * 600
    assert f"HAL stream hz={rate} received=" in kernel
    assert (f"HAL rate={rate} expected={frames} delivered={frames} lost=0 pending=0 "
            f"overload_delivered=64 overload_lost={frames-64} overload_pending=0") in duration
assert build.count("test result: ok.") == 2
for name in ("normal", "diag"):
    digest = hashlib.sha256((out / name).read_bytes()).hexdigest()
    assert f"{digest}  /out/{name}" in build
proof = out / "proof"
proof.mkdir(exist_ok=True)
for name, log in (("duration", duration), ("kernel", kernel), ("build", build)):
    lines = [line for line in log.splitlines() if re.search(
        r"HAL |V43 service=|POWER_SUPPLY_|reboot: Power down|Linux version |"
        r"test result:|^test tests::| /out/(normal|diag)$", line)]
    (proof / (name + ".txt")).write_text("\n".join(line.rstrip() for line in lines) + "\n")
print("04-03 PASS")
