"""Verify the post-fix run and emit only counters, synthetic labels and digests."""
from hashlib import sha256
from pathlib import Path
import re
import sys

if not __debug__:
    raise RuntimeError("verification requires assertions")
root = Path(__file__).resolve().parents[2]
import os
base = root / "out" / os.environ.get("M7_OUT", "03m7")
lab, tests, series, media, normal, dev, cold, absent = sys.argv[1:]


def digest(file):
    with file.open("rb") as stream:
        value = sha256()
        while chunk := stream.read(1 << 20):
            value.update(chunk)
    print(value.hexdigest(), file.relative_to(root))


def logs(folder):
    for name in ("host.log", "serial.log"):
        digest(folder / name)
    host, guest = ((folder / name).read_text(errors="replace")
                   for name in ("host.log", "serial.log"))
    assert "reboot: Power down" in guest
    assert not any(x in guest for x in ("Kernel panic", "EXT4-fs error", "Out of memory:",
                                       "reason=protocol", "W1 engine failure"))
    return host, guest


def batch(tag, mode):
    folder = base / tag
    digest(folder / "batch.log")
    text = (folder / "batch.log").read_text()
    assert f"PASS {mode} 1 exit=0" in text.splitlines()
    host, guest = logs(folder / "1")
    assert f"PASS {mode} 1" in host.splitlines()
    return host, guest


for image in (lab, normal, dev, tests + "/image"):
    print(image)
    print((base / image / "SHA256SUMS").read_text().strip())
for name in ("desktop","taskd"):
    digest(base / lab / "release" / name)
for file in sorted((base / media / "media").glob("*.vapp")):
    digest(file)
for file in ("media/1.vapp", "fault-service"):
    digest(base / (series + "-cut") / file)
for i in range(1,4):
    host, guest = logs(base / tests / f"fault-{i}")
    assert "M7 faults PASS" in host and "02-01 PASS clean shutdown" in host
    assert re.findall(r"M7 recovered (\w+)",guest)==["app","display","session","desktop"]
    reconnect = re.findall(r"desktop\[(\d+)\]: desktop display disconnected, reconnect=(\d+)",guest)
    assert [x[1] for x in reconnect] == ["1","2"] and reconnect[0][0]==reconnect[1][0]
    seconds = int(re.search(r"M7 limited seconds=(\d+)",guest)[1])
    assert 0 < seconds < 60
    print("PASS faults", i, "reconnect=2 recovered=4 limited_seconds=", seconds)
for i in range(1,11):
    host, guest = logs(base / tests / f"{series}-{i}")
    assert "PASS bridge" in host and guest.count("W2 PASS round=")==20
    assert "W2 ordinary child external worker denied PASS" in guest
    assert re.search(r"T2 empty id=3 epoch=\d+ reason=closed",guest)
    assert "layout timed out" not in guest
    print("PASS bridge",i,"rounds=20 contexts=denied exit=closed")

host, guest = batch(series + "-dual", "pair")
assert "PASS pair private indexes and blobs" in (base / (series+"-dual") / "batch.log").read_text()
assert guest.count("V4 ready volume=")==22
assert guest.count("V5 files.read EXPIRED")==41
assert guest.count("V5 storage.get NOT_FOREGROUND")==20
assert guest.count("PAIR directory epoch foreign-blob restart PASS")==20
assert len(re.findall(r"T2 empty id=3 epoch=\d+ reason=closed", guest))==21
for i in range(21):
    app, n = "AB"[i%2], i//2+1
    assert f"PASS installed {i} {app} {n}" in host.splitlines()
    for state in ("READY","SAVED","PASS"):
        assert f"N6 test PAIR {app} {state} {n}" in host.splitlines()
    print("PASS", "seed" if not i else "switch", i, app, n,
          "CSP fetch/worker, private record, restart, stale handle, JPEG",
          "foreign blob/epoch denied" if i else "baseline")
host, guest = batch(series + "-revoke","revoke")
assert guest.count("V5 decision EXPIRED")==guest.count("V4 revoke OK")==10
assert guest.count("V5 decision OK")==guest.count("V5 files.release OK")==1
assert "N6 test CUT RECOVERED" in host
for i in range(1,11):
    assert f"PASS revoke during capture {i}" in host.splitlines()
    print("PASS revoke", i, "EXPIRED")
print("PASS grant again, read and release")
host, guest = batch(series + "-permission","permission")
assert guest.count("V5 camera.capture OK")==30
assert guest.count("V5 decision DENIED")==guest.count("M6 shield requested")==10
assert "V5 decision OK" not in guest
assert host.count("PERMISSION ")==10
print("PASS deny=10 background=10 lock=10 grants=0")
host, guest = batch(series + "-locks","locks")
assert guest.count("M6 shield requested")==20 and host.count("LOCK ")==10
print("PASS switch lock=10 resume lock=10")
batch(cold,"cold")
host, guest = batch(absent,"absent")
assert "V5 decision OK" not in guest and "V5 storage.commit OK" not in guest
for i in range(10):
    digest(base / absent / "1" / f"absent{i}.png")
print("PASS normal cold boot, absent camera requests=10 grants=0")
