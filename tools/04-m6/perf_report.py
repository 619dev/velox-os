"""Score six alternating pairs, count failures, check cold task identity and disk evidence."""

import csv
import hashlib
import re
import sys
from pathlib import Path

src = Path("out/04m6") / sys.argv[1]
dest = Path("docs/04-m6")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


log = (src / "log").read_text()
assert re.findall(r"^PASS (\d+ (?:rc2|m6))$", log, re.M) == [
    f"{n} {image}" for n in range(1, 7) for image in ("rc2", "m6")
]
assert log.count("reboot: Power down") == 0 or log.count("reboot: Power down") == 12
proof = [
    line
    for line in log.splitlines()
    if re.match(r"^(?:PASS |notes |[a-f0-9]{64}  (?:rc2|m6)\.raw)", line)
]
values = {}
metrics = ("cold", "resume", "switch")
with (dest / "notes.csv").open("w") as f:
    out = csv.writer(f, lineterminator="\n")
    out.writerow(["pair", "image", "round", "task_epoch", *metrics])
    for n in range(1, 7):
        for image in ("rc2", "m6"):
            root = src / f"{n}-{image}"
            h = (root / "host.log").read_text()
            s = (root / "serial.log").read_text(errors="replace")
            assert "reboot: Power down" in s and h.count("frame=native") == 5
            assert (
                s.count('V4 verified installed id="org.example.notes" version=3') == 5
            )
            epochs = re.findall(r"T2 empty id=3 epoch=(\d+) reason=closed", s)
            assert len(set(epochs)) == len(epochs) == 5
            rows = re.findall(r"MEASURE (\d+) (\w+) ([\d.]+)", h)
            assert len(rows) == 15
            for i, epoch in enumerate(epochs, 1):
                samples = {k: float(t) for idx, k, t in rows if int(idx) == i}
                out.writerow([n, image, i, epoch, *[samples[k] for k in metrics]])
                for k in metrics:
                    values.setdefault((image, k), []).append(samples[k])
            proof.append(
                f"{n} {image} {digest(root / 'host.log')} {digest(root / 'serial.log')}"
            )
for k in metrics:
    times = [sorted(values[(image, k)]) for image in ("rc2", "m6")]
    assert all(len(x) == 30 for x in times)
    ratio = times[1][28] / times[0][28]
    proof.append(
        f"{k} p95,max rc2={times[0][28]:.6f},{times[0][29]:.6f} m6={times[1][28]:.6f},{times[1][29]:.6f} ratio={ratio:.6f}"
    )
    print(proof[-1])
    assert ratio <= 1.15
(dest / "notes.txt").write_text("\n".join(proof) + "\n")
