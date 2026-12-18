"""Check durable outcomes, RPC service tests and full desktop serial logs."""

import hashlib
from pathlib import Path
import sys
import re

root = Path("out/03m5")
assert __debug__


def read(path):
    return path.read_text(errors="replace")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


print("03-05 QEMU ARM64 virt-9.2 TCG offline")
lab = root / "power1/proof"
host = read(root / "p1.log")
assert "60 cuts recovered seq 31 PASS" in host and "Pass 5:" in host
assert read(lab / "policy.log").count("isolation retry conflict PASS") == 10
assert "V5 v5-seed PASS" in read(lab / "seed.log")
seq = 1
print(
    "Storage: actual QEMU SIGKILL, same ext4, next boot checks previous result before arming"
)
for phase in ("copy", "blob", "index", "committed", "before-reply", "after-reply"):
    for i in range(10):
        tag = f"{phase}-{i}"
        log = lab / (tag + ".log")
        s = read(log)
        assert f"V5 recovery seq={seq} one-blob PASS" in s and f"V4 CUT {phase}" in s
        assert f"{tag} SIGKILL {phase}" in host
        if phase in ("committed", "before-reply", "after-reply"):
            seq += 1
        print(tag, "expected after restart", seq, sha(log))
assert f"V5 recovery seq={seq} one-blob PASS" in read(lab / "last.log")
print("Final restart", seq, "e2fsck PASS", sha(lab / "last.log"))
rpc = root / sys.argv[1] / "services/services.log"
s = read(rpc)
assert (
    "v5-full NO_SPACE old seq=1 PASS" in s
    and "v5-ro STORAGE_OFFLINE old seq=1 PASS" in s
)
assert s.count("bidirectional restart PASS") == 10 and "V5 v5-services PASS" in s
print(
    "Service harness: controlled registry and foreground phases, actual Unix socket and child restart",
    sha(rpc),
)
for line in s.splitlines():
    if line.startswith(("V5 RPC", "V5 v5-full", "V5 v5-ro")):
        print(line)
volumes = set()
for name, case in zip(
    sys.argv[2:], ["install", "restore", "rounds", "restore"], strict=True
):
    directory = root / name
    serial = directory / "serial.log"
    s = read(serial)
    test = read(directory / "host.log")
    assert f"PASS {case}" in test and "reboot: Power down" in s
    assert not re.search("Kernel panic|reason=ui-timeout|Out of memory:", s)
    # Distinguish systemd destroying the display after the completed test from
    # any runtime failure. Require an independent clean reboot of that volume.
    if "W1 engine failure" in s:
        assert case == "rounds" and s.count("W1 engine failure") == 1
        stop = s.index("velox-display.service", s.rindex("V5 files.read OK"))
        assert "Stopping" in s[stop - 45 : stop]
        end = s.index("W1 engine failure sending on a closed channel")
        assert stop < end < s.rindex("reason=exit")
        print(
            "Shutdown warning after final read and display stop:",
            s[end:].splitlines()[0],
        )

    vol = re.search(r"V4 ready volume=(\S+)", s)[1]
    print(case, vol, sha(serial))
    for token in (
        "uid=61008",
        "W2 handshake epoch=1",
        "V5 storage.get OK",
        "V5 files.read OK",
    ):
        assert token in s, token
    if case == "rounds":
        rounds_volume = vol
        assert test.count("ROUND ") == 10
        for marker in (
            "V5 decision DENIED",
            "V5 decision CANCELLED",
            "V5 decision OK",
            "V5 storage.commit OK",
            "M6 shield requested",
            "phase=Frozen",
        ):
            assert s.count(marker) == 10, (marker, s.count(marker))
        assert len(re.findall(r"T2 empty id=3 epoch=\d+ reason=clear", s)) == 10
        assert s.count("V5 files.read OK") >= 21
        for i in range(1, 11):
            print(
                "round",
                i,
                "deny cancel background grant commit lock restore",
                sha(directory / f"round{i}.png"),
            )
    elif case == "install":
        volumes.add(vol)
        for token in (
            "V5 files.pick OK",
            "V5 decision DENIED",
            "V5 decision CANCELLED",
            "V5 decision OK",
            "V5 storage.commit OK",
            "V5 files.release OK",
            "V5 storage.status OK",
            "V4 desktop revoke Access revoked",
        ):
            assert token in s, token
            print(token)
    else:
        if name == sys.argv[-1]:
            assert vol == rounds_volume
            assert "T2 empty id=3" in test and "W1 present home" in test
        else:
            volumes.add(vol)
        assert "V5 camera.capture UNAVAILABLE" in s and "V5 storage.commit" not in s
        print("normal image: restored private attachment, camera UNAVAILABLE")
assert len(volumes) == 1
volume = read(root / "volume.txt").strip()
assert "offline index and object PASS " + vol in volume
print(volume)
print("03-05 PASS")
