"""Verify the two independent QEMU campaigns before publishing their summary."""

import hashlib
import re
import sys
from pathlib import Path
from PIL import Image, ImageChops

base = Path("out/03m4")
assert __debug__


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def recovery():
    logs = base / "recovery/e"
    run = (base / "e.log").read_text()
    assert "V4 CRASH PASS" in run and "Pass 5:" in run
    lab = (logs / "cycles.log").read_text()
    assert lab.count("reinstall PASS") == 10
    for error in (
        "BAD_SIGNATURE",
        "RESOURCE_MISMATCH",
        "VERSION_CONFLICT",
        "BUSY",
        "UNTRUSTED_SIGNER",
        "ACTIVATION_FAILED",
    ):
        assert error in lab
    print("03-E / QEMU virt-9.2 ARM64 / ext4 / readiness callback substituted")
    print(*[s for s in lab.splitlines() if s.startswith("V4 DENY")], sep="\n")
    volumes = set()
    for phase in (
        "unpack",
        "before-pointer",
        "after-pointer",
        "migration",
        "before-commit",
        "after-commit",
        "cleanup",
        "uninstall",
    ):
        want = (
            0
            if phase == "uninstall"
            else 2
            if phase in ("after-commit", "cleanup")
            else 1
        )
        for i in range(1, 6):
            tag = f"{phase}-{i}"
            assert f"{tag} SIGKILL {phase}" in run
            paths = [logs / (tag + x + ".log") for x in ("", "-recover", "-again")]
            cut, first, second = [p.read_text(errors="replace") for p in paths]
            assert "V4 CUT " + phase in cut and "V4 DONE" not in cut
            assert "V4 replay" in first and "V4 replay" not in second
            checks = []
            for s in (first, second):
                assert "V4 DONE" in s and "reboot: Power down" in s
                checks.append(
                    re.search(
                        r"V4 CHECK volume=(\S+) seq=(\d+) version=(\d+) PASS", s
                    ).groups()
                )
            assert checks[0] == checks[1] and int(checks[0][2]) == want
            volumes.add(checks[0][0])
            print(
                tag,
                "SIGKILL version",
                want,
                "seq",
                checks[0][1],
                checks[1][1],
                "logs-sha256",
                hashlib.sha256(b"".join(p.read_bytes() for p in paths)).hexdigest(),
            )
    assert len(volumes) == 1
    print("volume", volumes.pop(), "40 cuts / 80 checks / e2fsck PASS")


def desktop():
    print("03-04 / systemd / Smithay / Chromium / no NIC")
    volumes = set()
    for name, case in zip(
        sys.argv[1:],
        (
            "install",
            "readonly",
            "update",
            "full",
            "missing",
            "damaged",
            "incompatible",
            "restore",
            "reject",
            "disable",
            "remove",
            "cycles",
        ),
        strict=True,
    ):
        root = base / name
        serial = root / "serial.log"
        s = serial.read_text(errors="replace")
        host = (root / "host.log").read_text()
        assert host.strip().endswith("PASS " + case) and "reboot: Power down" in s, name
        assert not re.search(
            "Kernel panic|Out of memory:|W1 engine failure|reason=ui-timeout", s
        )
        print(case, "serial-sha256", sha(serial))
        if case in ("missing", "readonly", "damaged", "incompatible"):
            assert (
                "V4 limited storage" in s
                and "Storage unavailable" in s
                and "M4 count=1" in s
            )
            print("  limited storage / Counter 1")
            continue
        volume, seq = re.search(r"V4 ready volume=(\S+) seq=(\d+)", s).groups()
        print("  volume", volume, "start", seq)
        if case == "cycles":
            assert host.count("CYCLE ") == 10 and s.count("V4 trial verified") == 30
            assert s.count("V4 clear OK") == 10 and s.count("V4 remove OK") == 20
            assert s.count("V4 panel back action=0") == 10
            for i in range(10):
                for j, op in enumerate(
                    ("confirm", "confirm", "remove", "confirm", "remove"), 1
                ):
                    assert f"V4 {op} OK seq={5 * i + j} " in s
                print(
                    "  cycle",
                    i + 1,
                    "cancel install update clear remove reinstall remove PASS seq",
                    5 * i + 5,
                )
            continue
        volumes.add(volume)
        assert int(seq) == (
            0 if case == "install" else 1 if case in ("full", "update") else 2
        )
        if case == "remove":
            assert "V4 remove OK seq=3 dev=true apps=0" in s
        else:
            version = 1 if case in ("install", "full") else 2
            for marker in [
                "V4 desktop open",
                "T2 launch id=3",
                "uid=61008",
                "W2 handshake",
                "W1 present 3",
                "V4 application frame",
                "V4 input delivered",
                "T2 empty id=3",
                f'V4 verified installed id="org.example.notes" version={version}',
            ]:
                assert marker in s, (case, marker)
            if case == "update":
                baseline = root / "application.png"
            if case in ("restore", "reject", "disable"):

                def crop(file):
                    return Image.open(file).convert("RGB").crop((120, 496, 600, 580))

                # Compare the same Notes v2 label before and after reboot.
                before, after = crop(baseline), crop(root / "clicked.png")
                if case == "disable":
                    assert not ImageChops.difference(
                        before, crop(root / "application.png")
                    ).getbbox()
                # The label changes within the same blue button. A blank frame fails.
                assert before.getpixel((0, 0)) == after.getpixel((0, 0)) == (0, 91, 184)
                delta = ImageChops.difference(before, after).getbbox()
                assert delta and delta[0] > 80 and delta[2] < 400, case
                print("  v2 button label changed", delta, sha(root / "clicked.png"))
        for line in s.splitlines():
            if re.search(
                r"V4 (verified installed|trial verified|confirm |clear |remove |mode |preview [A-Z_]+$)|T2 (launch|empty) id=3",
                line,
            ):
                print(" ", line.split("]: ")[-1])
    assert len(volumes) == 1
    print("03-04 PASS")


recovery()
if len(sys.argv) > 1:
    desktop()
