"""Verify the last reconnect, collect only synthetic metrics."""

import sys
import re
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")

folder = Path("out/05m6") / sys.argv[1]
usb = (folder / "usb.log").read_text()
guest = (folder / "1/serial.log").read_text(errors="replace")
for label in ("TONE", "LINK"):
    records = [x.split() for x in usb.splitlines() if x.startswith(label + " ")]
    e = records[-1][1]
    records = [r for r in records if r[1] == e]
    op, kind, method = (
        ("played", 1, "audio.play")
        if label == "TONE"
        else ("link", 2, "network.observe")
    )
    section = guest.split(f"M56 pair {kind} {e}\n")[1].split(f"M56 pair 0 {e}\n")[0]
    opened = section.split(f"M56 open {kind} {e}\n")
    assert len(opened) == 2 and f"V5 native prompt {method}" in opened[0]
    if kind == 1:
        assert (
            "V5 decision DENIED" in opened[0]
            and opened[0].count("V5 native prompt audio.play") == 2
        )
        assert len(records) == 10 and all(r[3:5] == ["48000", "48000"] for r in records)
    # The bridge and guest transport log independently. Bound both events
    # to the same pair and reject any delivery following transport close.
    window = guest.split(f"M56 pair {kind} {e}\n")[1].split("M56 pair ", 1)
    assert len(records) >= 10 and window[1].startswith(f"0 {e}\n")
    tail = window[1].split("M56 pair ", 1)[0]
    assert f"M56 {op} " not in tail
    if "V5 cancelSession OK" not in section:
        assert tail.count("V5 cancelSession OK") == 1
        assert "V5 native prompt" not in tail.split("V5 cancelSession OK")[0]
        times = [float(re.search(r"\[\s*([0-9.]+)\]", line)[1])
                 for line in guest.split(f"M56 pair {kind} {e}\n")[1].splitlines()
                 if f"M56 pair 0 {e}" in line or "V5 cancelSession OK" in line]
        assert 0 <= times[1]-times[0] <= 1
        print(label, "cancel acknowledgement after close ms", round((times[1]-times[0])*1000))
    assert [r[2:] for r in records] == [
        line.split(f"M56 {op} {e} ")[1].split()
        for line in section.splitlines()
        if f"M56 {op} {e} " in line
    ]
    print(label, "new pair", e, "receipts", len(records), "verified and stopped")
assert "GUEST CLOSED" in usb
