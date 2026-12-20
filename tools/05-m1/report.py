"""Extract only non-user QA records from a completed batch."""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

base = Path("out/05m1")
batch = base / sys.argv[1]
subprocess.run(["bash", "tools/05-m1/check"], check=True)
build = (base / "build.log").read_text()
serial = (batch / "serial.log").read_text(errors="replace")
boot = (batch / "boot.log").read_text()
if build.count("test result: ok. 7 passed; 0 failed") != 2:
    sys.exit("missing unit tests")
if "reboot: Power down" not in serial or "VELOX_DATA:" not in boot:
    sys.exit("incomplete shutdown")
def require(ok, msg):
    if not ok:
        sys.exit(msg)

records = re.findall(r"\[\s*(\d+\.\d+)\] bash\[\d+\]: M51 ([^\n]+)", serial)
require(records and records[-1][1] == "PASS" and "M51 FAIL" not in serial, "failed guest")
desktop = set(re.findall(r"\bdesktop\[(\d+)\]:", serial))
require(len(desktop) == 1 and "desktop page=Locked" in serial, "desktop")
counts = dict(audit=1, detach=10, consumer=10, crash=10, bus=10,
              watchdog=1, limit=5, window=5, ordinary=1)
pending = {(d, k, i) for d in ("audio", "network", "camera")
           for k, n in counts.items() for i in range(1, n+1)}
for domain in ("audio", "network", "camera"):
    refusal = f"velox-resource@{domain}.service: Start request repeated too quickly."
    require(serial.count(refusal) == counts["limit"], refusal)
limits = {}
for ts, event in records[:-1]:
    kind, domain, *args = event.split()
    i = int(args.pop(0)) if counts[kind] > 1 else 1
    pending.remove((domain, kind, i))
    if kind == "limit":
        require(args in (["signal"], ["start-limit-hit"]), event)
        limits[domain, i] = float(ts)
    elif kind == "ordinary":
        require(args == ["absent"], event)
    elif kind == "audit":
        require(len(args) == 2 and args[1] == "2", event)
    else:
        old, gen, new, after = map(int, args)
        if kind == "detach":
            require(old == new and after == gen + 2, event)
        elif kind == "consumer":
            require((old, gen) == (new, after), event)
        else:
            require(old != new and after == 2, event)
        if kind == "window":
            require(float(ts) - limits[domain, i] >= 60, event)
require(not pending, str(pending))
out = batch / "report"
out.mkdir(exist_ok=True)
(out / "events.txt").write_text("".join(f"{t} {e}\n" for t, e in records))
(out / "vectors.txt").write_bytes((base / "vectors").read_bytes())
summary = ["desktop_pid=" + next(iter(desktop)), "poweroff=ok", "rust_tests=7+7",
           "vectors=108", "systemd_start_refusals=5+5+5", "per_domain=" + str(counts)]
for f in (base/"normal", base/"diagnostic", base/"build.log",
          batch/"serial.log", batch/"boot.log", out/"events.txt", out/"vectors.txt"):
    digest = hashlib.sha256(f.read_bytes()).hexdigest()
    if f.name in ("normal", "diagnostic"):
        require(digest in build, f.name)
    summary.append(f"{digest}  {f.name}")
(out/"summary.txt").write_text("\n".join(summary)+"\n")
