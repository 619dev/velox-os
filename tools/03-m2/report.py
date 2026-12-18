"""Verify the complete powered-off guest log and retain only test metadata."""

from pathlib import Path
import hashlib
import re
import sys

root = Path(__file__).resolve().parents[2] / "out/03m2"
folder = root / sys.argv[1]
serial = (folder / "serial.log").read_text(errors="replace")
host = (folder / "host.log").read_text()
assert "PASS bridge" in host and "reboot: Power down" in serial
assert "arch=aarch64" in serial and "M3 protected output" in serial
active = serial.split("T2 empty id=3", 1)[0]
assert not re.search(
    r"Kernel panic|Out of memory:|W2 FAIL|W1 engine failure|layout timed out|M5 revoke focus",
    active,
)
assert re.search(r"T2 empty id=3 epoch=\d+ reason=closed", serial)
assert active.count("W1 verified top-level notes=100") == 21
assert active.count("W2 handshake") == 41 and active.count("W2 revoked") == 20
assert "W2 Rust vectors limits contracts PASS" in active
assert "W2 ordinary child external worker denied PASS" in active
assert re.findall(
    r"W2 PASS round=(\d+) react vue reload restore cancel timeout late disconnect gap contracts limits",
    active,
) == list(map(str, range(1, 21)))
tail = active.split("W2 PASS round=20 ", 1)[1]
assert "W1 group frozen=true" in tail and "W1 group frozen=false" in tail
events = re.findall(r"W2 event (windowChanged|visibilityChanged) seq=(\d+)", tail)
assert [name for name, _ in events].count("visibilityChanged") == 2
assert any(name == "windowChanged" for name, _ in events)
for name, seq in events:
    after = tail.split(f"W2 event {name} seq={seq}", 1)[1]
    assert any(
        int(number) >= int(seq)
        for number in re.findall(r"W2 delivered seq=(\d+)", after)
    )
for path in [folder / "serial.log", folder / "host.log", root / "probe.js"]:
    print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name)
for line in serial.splitlines():
    if re.search(
        "W2 (PASS|event|delivered|Rust|ordinary)|W1 group frozen|T2 empty id=3|reboot: Power down",
        line,
    ):
        print(line.rstrip())
print("03-02 PASS | 21 verified documents, 41 handshakes, 20 revocations")
