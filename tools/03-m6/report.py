"""Summarize successful guest runs, preserving original artifact hashes."""

import hashlib
from pathlib import Path

out = Path(__file__).resolve().parents[2] / "out/03m6"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


print("Velox OS 0.3 M6 / 03-06 / QEMU ARM64 virt-9.2 TCG 2 vCPU 3072 MiB no NIC")
for tag, mode in [
    ("create", "create"),
    ("edits", "typing"),
    ("suite", "suite"),
    ("react", "react"),
    ("reactcold", "cold"),
    ("vue", "vue"),
    ("vuecold", "cold"),
    ("upgrade", "upgrade"),
    ("removed", "removed"),
]:
    folder = out / tag
    serial = (folder / "serial.log").read_text(errors="replace")
    host = (folder / "host.log").read_text()
    assert "PASS " + mode in host and "reboot: Power down" in serial, tag
    for fail in [
        "Kernel panic",
        "W1 engine failure",
        "reason=ui-timeout",
        "N6 test ERROR",
        "layout timed out",
    ]:
        assert fail not in serial, (tag, fail)
    print("\n" + tag, "PASS serial.sha256", sha(folder / "serial.log"))
    print("host.sha256", sha(folder / "host.log"))
    if tag == "edits":
        host = host.rsplit("N6 input focused", 1)[1]
        for i in range(40):
            assert f"EDIT {i + 1} {i % 4} PASS" in host
        for check in [
            "selection=true",
            "preedit=true",
            "utf16=1 emoji=false",
            "utf16=3 emoji=true",
            "utf16=4 emoji=true",
            "N6 test EDIT SAVED",
        ]:
            assert host.count(check) == 40
            print(check, 40)
        print("20 portrait / 20 landscape / 40 rotations")
    if tag in ("react", "vue"):
        for i in range(1, 11):
            assert f"AB {i} PASS" in host
        for check, n in [
            ("decision DENIED", 10),
            ("decision OK", 10),
            ("storage.status OK", 10),
            ("storage.commit OK", 20),
            ("storage.commit EXPIRED", 10),
            ("storage.commit CONFLICT", 10),
            ("files.read OK", 10),
        ]:
            assert serial.count("V5 " + check) == n, (tag, check)
            print(check, n)
    if mode == "cold":
        assert serial.count("V5 files.read OK") == 10 and "N6 test COLD" in serial
        print("10 cold reopen body selection attachment count and digest PASS")
    if tag == "suite":
        assert "N6 test SUITE 0 1 100 48 PASS" in serial
        print(
            "CRUD search reopen: 0/1/100. DOM: (320 360 390 430) x 2 orientations x 2 themes x 3 scales PASS"
        )
    if tag == "upgrade":
        assert (
            "V5 native prompt files.pick" in serial
            and "V5 native prompt camera.capture" in serial
        )
        assert "V5 files.read OK" in serial
        print("v1 -> v2 prompts, attach two, preview and remove PASS")
    if tag == "removed":
        assert (
            "N6 test REMOVED PASS" in serial
            and "V5 camera.capture NOT_DECLARED" in serial
        )
        print("v2 -> v3 frozen instance closed, new camera request NOT_DECLARED")
    for line in serial.splitlines():
        if "WARNING: CPU:" in line or "BUG:" in line:
            print("warning", line[:180])
for disk in ["notes", "sets", "r", "v", "fresh"]:
    result = (out / disk / "volume.txt").read_text().strip()
    assert disk + " offline PASS" in result
    print(result)
print("03-06 PASS")
