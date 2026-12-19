"""Check aggregate records against whitelisted QEMU events, never export raw serial."""

import sys
import json
import re
from pathlib import Path

dest = Path("docs/04-m5")
if len(sys.argv) > 1:
    root = Path("out/04m5") / sys.argv[1]
    source = (root / "1/serial.log").read_text(errors="replace").splitlines()
    events = []
    seen = set()
    for line in source:
        match = re.fullmatch(
            r"\[\s*(\d+\.\d+)\] (?:velox-devices|taskd|vappd)\[\d+\]: (.+)", line
        )
        if not match:
            continue
        t, s = match.groups()
        if re.fullmatch(
            r"V45 (?:paired \d+|closed \d+ frames=\d+|rejected|ingress ready)|V43 service=(?:sensor|battery) generation=\d+ source=(?:Some\(Phone\)|None)|V5 (?:native prompt device[.]request(?:[.]test)?|decision OK|cancelSession OK|sensors.drain (?:DISCONNECTED|EXPIRED))",
            s,
        ):
            events.append((t, s))
        if re.fullmatch(r"N6 test HAL React Live [0-9 ]+", s):
            g = s.split()[5]
            if g not in seen:
                events.append((t, s))
            seen.add(g)
            last = t, s
        if s.startswith("V45 closed ") and seen and last not in events:
            events.append(last)
    (dest / "events.txt").write_text(
        "".join(f"{t} {s}\n" for t, s in sorted(events, key=lambda x: float(x[0])))
    )
    (dest / "summary.jsonl").write_bytes((root / "summary.jsonl").read_bytes())

binder = (dest / "binder.txt").read_text()
for v in [1, 2]:
    assert (
        f"client={v} server={3 - v} version+deny+unknown=20 reads=100 ready=0" in binder
    )
for n in range(1, 11):
    assert (
        f"death {n}\nclient=2 server=1 version+deny+unknown=1 reads=100 ready={n}\n"
        in binder
    )
rows = [json.loads(line) for line in (dest / "summary.jsonl").read_text().splitlines()]
runs = [r for r in rows if "duration" in r]
assert len(runs) == 3
for r in runs:
    assert r["duration"] >= 600 and abs(25 - r["hz"]) < 0.1
    assert r["sent"] == r["last"] - r["first"] + 1
    assert r["sent"] >= r["delivered"] >= 0.99 * r["sent"]
    assert len(r["battery"]) >= 10
    for _, p, q, on, ref in r["battery"].values():
        assert abs(p - q) <= 1 and on == ref
    assert set(r["faces"]) == set("+X -X +Y -Y +Z -Z".split())
    for d, n, m in r["faces"].values():
        assert d >= 10 and n >= 240 and 8.8 <= m <= 10.8
    print(r["session"], r["duration"], r["hz"], r["delivered"], len(r["battery"]))

events = (dest / "events.txt").read_text()
assert events.count("V45 rejected") == 2
pairs = re.split(r"(?m)^(\d+\.\d+) V45 paired (\d+)\n", events)
by_gen = {}
for a, i, part in zip(pairs[1::3], pairs[2::3], pairs[3::3]):

    def stamp(token):
        return float(re.search(r"(?m)^([\d.]+) " + token, part)[1])

    live = re.findall(r"React Live (\d+) (\d+) (\d+) (\d+) ", part)
    if not live:
        print("incomplete", i)
        continue
    g = int(live[0][0])
    assert g not in by_gen
    assert stamp("V5 decision OK") <= stamp("N6 test HAL React Live")
    offline = max(
        stamp("V43 service=" + k + r" generation=\d+ source=None")
        for k in ("battery", "sensor")
    )
    closed = stamp("V45 closed")
    request = stamp("V5 native prompt") - float(a)
    assert 0 < request <= 10
    by_gen[g] = (request, max(0, offline - closed), part)
    for row in rows:
        if row.get("generation") == g:
            for r in runs:
                if r["session"] == row["session"]:
                    assert list(map(int, live[-1][1:])) == [
                        r["first"],
                        r["last"],
                        r["delivered"],
                    ]
                    assert int(re.search(r"frames=(\d+)", part)[1]) >= r["last"]
assert all(
    next(
        row["generation"]
        for row in rows
        if row.get("session") == r["session"] and "generation" in row
    )
    in by_gen
    for r in runs
)
for kind in ("exit", "revoke", "usb", "lock"):
    passed = []
    for r in rows:
        if r.get("kind") != kind or "generation" not in r:
            continue
        sid = r["session"]
        record = [s for s in rows if s.get("session") == sid]
        if kind in ("usb", "lock") and not any(
            s.get("observed") == kind for s in record
        ):
            continue
        g = r["generation"]
        request, delay, part = by_gen[g]
        if kind == "revoke" and "V5 cancelSession OK" not in part:
            continue
        assert "V5 sensors.drain EXPIRED" in part
        after = next(s for s in rows if s.get("generation", 0) > g)
        assert by_gen[after["generation"]][0] <= 10
        recovery = next(
            s["request_s"]
            for s in rows
            if s.get("session") == after["session"] and "request_s" in s
        )
        total = delay + max(s.get("tail_s", 0) for s in record)
        print(kind, sid, round(total, 3), recovery)
        assert total <= 3 and recovery <= 10
        passed.append(sid)
    assert len(set(passed)) >= 5

negative = (dest / "negative.txt").read_text()
assert (
    negative.index("decision DENIED")
    < negative.index("decision OK")
    < negative.index("React Live")
)
assert "V45 rejected" in negative and "sensors.drain EXPIRED" in negative
assert "React Live" not in negative.split("V45 paired 2")[1]
assert "reboot: Power down" in negative
