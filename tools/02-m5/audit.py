"""Audit the guest's lifecycle trace independently of the QMP observations."""
from collections import Counter
from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
s = (root / "serial.log").read_text(errors="replace")
host = (root / "host.log").read_text()
assert "T2 PASS locked no-orphans" in s and "PASS Counter warm cold restart" in host
assert "02-01 PASS clean shutdown" in host
for error in ("T2 FAIL", "panicked", "T2 request error", "T2 poll error", "reason=transition-timeout"):
    assert error not in s, error
for i in range(6):
    m = re.search(fr"T2 stable id={i} seconds=(\d+) pids=(\d+) beats=(\d+) usage_usec \d+ delta=0", s)
    assert m and int(m[1]) >= 30 and int(m[2]) == (2 if i else 1) and int(m[3]) > 0
for fault in ("unsaved", "committed", "Back", "Thawing"):
    assert f"T2 fault={fault}" in s and f"T2 recovered={fault}" in s
for name in ("one", "warm", "cold"):
    assert (root / f"{name}.png").stat().st_size > 1000

edges = Counter()
states = {}
for line in s.splitlines():
    if m := re.search(r"T2 launch id=(\d+) epoch=(\d+)", line):
        assert m[2] not in states
        states[m[2]] = (m[1], 0, "Starting")
    if m := re.search(r"T2 id=(\d+) epoch=(\d+) seq=(\d+) phase=(\w+)", line):
        task, seq, previous = states[m[2]]
        assert task == m[1] and seq + 1 == int(m[3]), line
        edges[previous, m[4]] += 1
        states[m[2]] = (task, seq + 1, m[4])
    if m := re.search(r"T2 empty id=(\d+) epoch=(\d+) reason=(\S+)", line):
        task, _, previous = states.pop(m[2])
        assert task == m[1]
        if m[3] == "pressure":
            assert previous == "Frozen"
            edges[previous, "Reclaimed"] += 1

required = {("Starting","Front"), ("Front","Back"), ("Back","Starting"),
            ("Back","Freezing"), ("Freezing","Frozen"), ("Frozen","Thawing"),
            ("Thawing","Starting"), ("Frozen","Reclaimed")}
assert set(edges) == required, edges
for edge, count in sorted(edges.items()):
    assert count >= 10, edge
    print(*edge, count)
victims = re.findall(r"T2 trim=\d+ victim=(\d+)", s)
assert victims == list("12345123450"), victims
assert s.count("reason=close") >= 10
assert "T2 pressure released" in s and "T2 recovered_kib=" in s
assert "T2 restart populated" in s
for n in (1, 3, 5):
    assert f"T2 mem n={n} load=0 " in s
print("02-05 PASS")
