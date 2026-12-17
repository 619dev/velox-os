"""Reconstruct per-client contact lifetimes from the test-only Wayland logs."""
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
trace = (root/"serial.log").read_text(errors="replace")
host = (root/"host.log").read_text()
active = set()
exits = cancels = starts = releases = 0
for line in trace.splitlines():
    if "M4 closed pid=" in line and active:
        if any(name!="Counter" for name,_ in active):
            raise ValueError(line)
        active.clear()
        exits += 1
    match = re.search(r"MT (Counter|Desktop) (down|move|up|cancel)(?: (\d+))?",line)
    if not match:
        continue
    client, action, slot = match.groups()
    pair = (client,slot)
    if any(name!=client for name,_ in active):
        raise ValueError("cross-window event "+line)
    if action=="cancel":
        if not active:
            raise ValueError("unexpected cancel "+line)
        active.clear()
        cancels += 1
    elif action=="down":
        if pair in active:
            raise ValueError("duplicate "+line)
        active.add(pair)
        starts += 1
    elif pair not in active:
        raise ValueError("orphan "+line)
    elif action=="up":
        active.remove(pair)
        releases += 1

for token, expected in [("TAP Desktop",2),("TAP Counter",100),("M1 desync",10),
                        ("M1 detached",10),("M1 rebound",10),("M1 attached",11),
                        ("M1 cancel",40),("M1 layout timed out",1),
                        ("M4 closed pid=",14),("restarts=0",3),("reboot: Power down",1)]:
    if trace.count(token)!=expected:
        raise ValueError((token,trace.count(token),expected))
if active or (starts,releases,cancels,exits)!=(234,194,30,10):
    raise ValueError((active,starts,releases,cancels,exits))
pages = re.findall(r"desktop page=(Locked|Home|System)",trace)
changes = [page for n,page in enumerate(pages) if not n or pages[n-1]!=page]
if changes != ["Locked","Home"]*3:
    raise ValueError(("lock/unlock",changes))
pids = re.findall(r"M4 connected uid=61005 pid=(\d+)",trace)
if len(set(pids))!=14 or pids!=re.findall(r"M4 closed pid=(\d+)",trace):
    raise ValueError("window identity")
for pid in pids[-4:]:
    if any(f"M4 count={n} pid={pid}" not in trace for n in (0,1)):
        raise ValueError(("regression counter",pid))
if "02-01 PASS clean shutdown" not in host or "FAIL" in trace:
    raise ValueError("missing successful shutdown")
print(f"PASS down={starts} up={releases} cancel={cancels} destroyed={exits} active=0 cross_window=0")
