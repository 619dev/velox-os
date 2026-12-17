"""Cross-check independent host actions, supervisor and display traces."""
import re
import hashlib
import struct
import sys
from pathlib import Path

root = Path(sys.argv[1])
s = (root/"serial.log").read_text(errors="replace")
host = (root/"host.log").read_text()
assert "02-01 PASS clean shutdown" in host
for token in ("panicked","reason=protocol","T2 poll error","T2 request error","Out of memory:", "reason=transition-timeout","reason=frame-timeout"):
    assert token not in s,token
if "M6 matrix complete" in s:
    for n in (1,3,5):
        for i in range(1,4):
            part = s.split(f"M6 start n={n} round={i}",1)[1].split(f"M6 pressure PASS n={n} round={i}",1)[0]
            assert f"M6 pressure PASS n={n} round={i}" in s
            victims = re.findall(r"victim=(\d+)", part)
            assert victims == ([] if n==1 else ["1"]), victims
            loads = [int(x) for x in re.findall(fr"T2 mem n={n} load=(\d+)",part)]
            assert loads==list(range(0,max(loads)+1,32)) and max(loads)<=2048
            assert "T2 low_kib" in part and "T2 recovered_kib" in part
            print("matrix",n,i,max(loads),"MiB",victims)
    print("M6 pressure PASS")
    raise SystemExit
assert "M6 clean registry" in s
assert "M6 preview slot=0" not in s
live = {}
front = None
# Taskd is the authoritative writer. Check every grant, not just the final frame.
events = r"T2 (launch |empty )?id=(\d+) epoch=(\d+) (?:seq=\d+ phase=(\w+)|reason=\S+|uid=\d+)"
for event in re.finditer(events, s):
    op, slot, epoch, phase = event.groups()
    if op == "launch ":
        assert slot not in live, (slot, live)
        live[slot] = epoch
        continue
    assert live.get(slot) == epoch, (event[0], live)
    if phase == "Front":
        assert front is None, (front, epoch)
        front = epoch
    if phase == "Back":
        assert front == epoch
        front = None
    if op == "empty ":
        del live[slot]
        if front == epoch:
            front = None
assert not live and front is None
assert s.count("phase=Front") == s.count("M6 foreground")

for part in s.split("M6 shield requested")[1:]:
    # A desktop repaint can be queued behind the shield. Judge actual scanout,
    # and only accept an unlock after the lock surface has been presented.
    before, marker, after = part.partition("M6 presented plane=locked")
    assert marker
    locked = before + after.split("Shell frame Velox",1)[0]
    assert "plane=app" not in locked and "plane=shell" not in locked
    assert "M6 preview" not in locked and "M6 foreground" not in locked
    assert "phase=Front" not in locked and "M4 focus=counter" not in locked
if "M6 journey PASS" in host:
    assert "M6 document PASS" in s and "Draft recovered rev=2 selected=true" in s
    assert "M4 count=3" in s and "phase=Thawing" in s
    # Header, revision, selected field, cursor and anchor in UTF-8 bytes,
    # first field length, body, and empty second field.
    document = struct.pack("<6Q", 0x564c5801, 2, 0, 9, 15, 15) + "今天去公园".encode() + bytes(24)
    assert hashlib.sha256(document).hexdigest() in Path(__file__).with_name("document").read_text()
    print("M6 journey PASS")
elif "M6 privacy" in host:
    for stage in ("switch","preview","restore"):
        assert host.count("M6 privacy "+stage+" ")==10
        assert len(list(root.glob(f"locked-{stage}-*.png")))==10
    print("M6 privacy PASS")
else:
    assert "M6 cross PASS" in host
    assert host.count("M6 switch ")==100
    assert s.count("replaced=true")>=20
    assert "Draft recovered rev=1" in s and "victim=0" in s
    assert "reason=ui-timeout" in s
    assert "M6 buttons pointer PASS" in host
    switches = re.findall(r"M6 foreground slot=(\d+) epoch=(\d+)",s)
    initial = {slot:epoch for slot,epoch in switches[:3]}
    assert len(initial)==3
    assert switches[4:104]==[(str(i%3),initial[str(i%3)]) for i in range(1,101)]
    assert s.count("reason=close")==2
    print("M6 switch PASS")
