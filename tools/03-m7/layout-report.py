"""Cross-check layout latency against the unchanged bridge and paired-app tests."""
from hashlib import sha256
from pathlib import Path
from statistics import median
import os
import re
import sys

if not __debug__:
    raise RuntimeError("assertions required")
base = Path("out") / os.environ.get("M7_OUT", "03m7")
series, tag = sys.argv[1:]
times = []
for group in (1, 2):
    companion = base / f"{tag}-pair-{group}"
    batch = (companion / "batch.log").read_text()
    assert "PASS pair 1 exit=0" in batch.splitlines()
    assert "PASS pair private indexes and blobs" in batch
    other = (companion / "1/host.log").read_text()
    assert other.count("PASS installed ") == 21
    # Both containers use the builder VM's monotonic clock. Check actual
    # activity around each rotation, not just that docker run is still alive.
    events = [float(t) for t in re.findall(r" (\d+\.\d+)$", other, re.M)]
    for n in range(5 * group - 4, 5 * group + 1):
        path = base / series / f"{tag}-{n}"
        data = (path / "serial.log").read_bytes()
        guest = data.decode(errors="replace")
        host = (path / "host.log").read_text()
        assert "PASS bridge" in host and "reboot: Power down" in guest, n
        assert guest.count("W2 PASS round=") == 20
        assert not re.search(r"layout timed out|reason=protocol|reason=ui-timeout|W1 engine failure|Kernel panic",guest)
        rev, = re.findall(r"M1 rotate rev=(\d+) turn=1",guest)
        duration, = re.findall(rf"M7 layout accepted rev={rev} elapsed_us=(\d+)",guest)
        assert 0 < int(duration) < 2_000_000
        after = guest.split(f"M7 layout accepted rev={rev} ",1)[1]
        assert "W1 present 3" in after and "reason=closed" in after
        at = float(re.search(r"W2 event windowChanged (\d+\.\d+)", host)[1])
        assert min(events) < at < max(events), ("missing load overlap", n)
        times.append(int(duration))
        print(n, "revision",rev,"us",duration,"companion",group,"serial",sha256(data).hexdigest())
print("PASS rounds",len(times),"median_us",median(times),"max_us",max(times))
