"""Check QMP runs and the independent guest console. Never echo editor data."""
from pathlib import Path
import re
import sys


def audit(root):
    serial = (root / "serial.log").read_text(errors="replace")
    host = (root / "host.log").read_text()
    for token in ("PASS input portrait=20 landscape=20", "02-01 PASS clean shutdown"):
        if token not in host:
            raise ValueError(token)
    for label in ("interrupt", "ime", "lock recovery"):
        if re.findall(rf"PASS {label} (\d+)", host) != list(map(str, range(1, 11))):
            raise ValueError(label)
    for token, expected in {
        "Draft wire PASS rounds=20 turn=0": 1,
        "Draft wire PASS rounds=20 turn=1": 1,
        "Draft application manager isolated": 11,
        "IME stale rejected": 40,
        "IME revoked": 10,
        "IME trusted ready": 11,
        "Draft saved=false rev=0": 1,
        "Draft saved=true rev=1": 1,
        "Draft recovered rev=1 selected=true": 10,
        "Draft exact PASS": 11,
        "M4 connected": 11,
        "restarts=0": 3,
        "panicked at": 0, "FAIL": 0, "M5 ui stalled": 0,
    }.items():
        if serial.count(token) != expected:
            raise ValueError((token, serial.count(token), expected))
    if serial.find("Draft saved=false") > serial.find("Draft saved=true"):
        raise ValueError("save order")
    samples = ("你好", "公元", "公园", "拟好", "🙂", "gongyuan", "nihao", "STALE_GUARD")
    if any(v in serial + host for v in samples) or re.search(r"(?<![.\d])593726(?!\d)", serial + host):
        raise ValueError("test input in logs")
    # Only the button entering Draft may generate a logged app touch action.
    if set(re.findall(r"TAP Counter (\d+)", serial)) != {"2"}:
        raise ValueError("key index leak")
    for name in ("keyboard", "candidates", "mixed", "landscape", "english-number",
                 "failed", "saved"):
        if not (root / f"{name}.png").read_bytes().startswith(b"\x89PNG"):
            raise ValueError(name)
    print("PASS ARM64 text-input-v3 / input-method-v2 portrait=20 landscape=20 stale=40")
    print("PASS rotate=10 field=10 focus=10 IME-kill=10 lock=10 service-restarts=0")
    print("PASS failed=1 retry=1 recovered=10 exact=11 no sample content in logs")


if __name__ == "__main__":
    audit(Path(sys.argv[1]))
