"""Audit only counts and comparisons. Do not publish hashes of phone images."""

import sys
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")
base = Path("out/05m6") / sys.argv[1]
raw = (base / "usb.log").read_text().splitlines()
serial = (base / "1/serial.log").read_text(errors="replace")
for k, phone, guest in [(1, "TONE", "played"), (2, "LINK", "link")]:
    epochs = [
        x.split()[1]
        for x in raw
        if x.startswith("PAIR ") and x.endswith("audio" if k == 1 else "network")
    ]
    epochs = [e for e in epochs if int(e) in ((2,3,4) if k==1 else (8,9,10))]
    assert len(set(epochs)) == 3
    for idx, e in enumerate(epochs):
        a = [x.split()[2:] for x in raw if x.startswith(f"{phone} {e} ")]
        b = [
            x.split(f"M56 {guest} {e} ")[1].split()
            for x in serial.splitlines()
            if f"M56 {guest} {e} " in x
        ]
        assert (
            a == b and len(a) >= 10 and all(int(x[0]) == i for i, x in enumerate(a, 1))
        )
        if k == 1:
            assert len(a) == 10 and all(x[1:3] == ["48000", "48000"] for x in a)
        else:
            assert a[0][1] == a[-1][1] and any(x[1] != a[0][1] for x in a)
        print(phone, idx + 1, len(a), "matched")
if len(sys.argv) > 2:
    assert len(sys.argv)==6 and len(set(sys.argv[3:]))==3
    folder = Path("out/05m6") / sys.argv[2]
    usb = (folder / "usb.log").read_text().splitlines()
    s = (folder / "1/serial.log").read_text(errors="replace")
    for i in map(int,sys.argv[3:6]):
        shots = [line.split() for line in usb if line.startswith(f"PHOTO {i} ")]
        assert [int(x[2]) for x in shots] == list(range(1, 11))
        section = s.split(f"M56 pair 3 {i}\n")[1].split(f"M56 pair 0 {i}\n")[0]
        parts = section.split(f"M56 received {i} ")[1:]
        assert len(parts) == 10
        for j, (shot, part) in enumerate(zip(shots, parts)):
            assert part.startswith(shot[3])
            expected = int(j % 2 == 1)
            for token in (
                "M56 delivered",
                "M56 confirmed",
                "V5 files.read OK",
                "V5 storage.commit OK",
                "V5 files.release OK",
            ):
                assert part.count(token) == expected
            assert part.count("V5 decision CANCELLED") == 1 - expected
            if expected:
                assert "sha256=" + shot[3] in part
        print(
            "CAMERA", i, "10 matched, confirmed 5, cancelled 5, unexpected delivery 0"
        )
