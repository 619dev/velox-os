"""Validate the sanitized report for a complete M7 delivery run."""
import json
import sys
from collections import defaultdict
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")
base = Path(sys.argv[1])
expected = {
    "cold": ("cold", 30), "live": ("live", 3), "absent": ("absent", 1),
    "serial-dual": ("pair", 1), "burst-pair-1": ("pair", 1),
    "burst-pair-2": ("pair", 1), "serial-revoke": ("revoke", 1),
    "serial-locks": ("locks", 1), "serial-permission": ("permission", 1),
}
for mode, count in dict(journey=11, mixed=1, permission=1, locks=1, perf=31).items():
    expected["m7delivery-" + mode] = mode, count
seen = defaultdict(list)
for line in sys.stdin:
    row = json.loads(line)
    name, n = row["batch"], row["round"]
    mode, count = expected[name]
    assert mode == row["case"] and row["accepted"], (name, n)
    assert "reboot: Power down" in row["events"]
    assert {"host.log", "serial.log"} <= row["hashes"].keys()
    if mode == "live":
        assert row["steps"] == list("12345")
    if mode == "pair":
        guest = (base / name / str(n) / "serial.log").read_text(errors="replace")
        assert row["restarts"] == guest.count("velox-packages.service: Scheduled restart job") == 21
    else:
        assert not row["restarts"], (name, n)
    seen[name].append(n)
for name, (_, count) in expected.items():
    assert sorted(seen[name]) == list(range(1, count + 1)), name
    print("PASS", name, count)
