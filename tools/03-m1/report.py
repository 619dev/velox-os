"""Cross-check guest process and compositor events against QMP actions."""

from pathlib import Path
import hashlib
import re
import sys

base = Path(__file__).resolve().parents[2] / "out/03m1"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check(name, case):
    folder = base / name
    serial = (folder / "serial.log").read_bytes()
    host = (folder / "host.log").read_bytes()
    guest = serial.decode(errors="replace")
    log = host.decode()
    require(f"PASS {case}" in log and "reboot: Power down" in guest, case)
    require("arch=aarch64" in guest and "M3 protected output" in guest, "missing guest")
    # systemd deliberately disconnects the desktop at poweroff.
    running = re.split(r"Stopping [^\n]*velox-desktop.service", guest, maxsplit=1)[0]
    require(
        not re.search(
            r"Kernel panic|Out of memory:|M5 revoke focus|layout timed out|first frame timeout|presentation timeout",
            running,
        ),
        "unexpected failure",
    )
    print(
        case,
        "serial",
        hashlib.sha256(serial).hexdigest(),
        "host",
        hashlib.sha256(host).hexdigest(),
    )
    starts = re.findall(r"T2 launch id=3 epoch=(\d+) uid=61008 pid=(\d+)", guest)
    ends = re.findall(r"T2 empty id=3 epoch=(\d+) reason=([a-z-]+)", guest)
    require([a for a, _ in starts] == [a for a, _ in ends], "residual task")
    expected = dict(cycles=30, editing=1, freeze=1, faults=15, audit=0)[case]
    require(len(starts) == expected, (case, starts))
    if case != "audit":
        require(
            guest.count("W1 verified top-level notes=100") == expected, "document count"
        )
        require(
            len(set(re.findall(r"compositor\[(\d+)\]: W1 present", guest))) == 1,
            "compositor restart",
        )
        require(
            len(set(re.findall(r"desktop\[(\d+)\]: desktop page=", guest))) == 1,
            "desktop restart",
        )
        if case != "faults":
            require(all(reason == "closed" for _, reason in ends), ends)
            require("W1 engine failure" not in guest, case)
    if case == "cycles":
        require(
            log.count("CYCLE ") == 30 and guest.count("M6 foreground slot=3 ") == 60,
            case,
        )
        for epoch, pid in starts:
            segment = guest.split(f"T2 launch id=3 epoch={epoch} ", 1)[1].split(
                f"T2 empty id=3 epoch={epoch} ", 1
            )[0]
            for token in (
                "W1 present 3",
                "preedit=true",
                "M6 foreground slot=1",
                f"M4 closed pid={pid}",
            ):
                require(token in segment, (epoch, token))
            after = (
                guest.split(f"T2 launch id=3 epoch={epoch} ", 1)[1]
                .split("T2 launch id=3 ", 1)[0]
                .rsplit("M6 foreground slot=3 ", 1)[1]
            )
            require("M4 focus=desktop" in after and "W1 present home" in after, epoch)
            require("W1 present 3" not in after.split("M4 focus=desktop", 1)[1], epoch)
        print("30 desktop returns, no stale Web presentation after focus return")
    elif case == "freeze":
        require(log.count("FREEZE ") == 10, case)
        require(
            guest.count("W1 group frozen=true")
            == guest.count("W1 group frozen=false")
            == 10,
            case,
        )
        entries = re.findall(
            r"\[\s*([\d.]+)\] taskd\[\d+\]: W1 group frozen=(true|false) members=(\d+) beats=(\d+)",
            guest,
        )
        require(len(entries) == 20, entries)
        for before, after in zip(entries[::2], entries[1::2]):
            seconds = float(after[0]) - float(before[0])
            require(
                before[1] == "true"
                and after[1] == "false"
                and before[2:] == after[2:]
                and seconds >= 30,
                (before, after),
            )
            print(
                "frozen_s", round(seconds, 3), "members", before[2], "beats", before[3]
            )
    elif case == "editing":
        require(log.count("EDIT ") == 20 and guest.count("M1 rotate rev=") == 20, case)
        for token in (
            "W1 copy nonempty=true",
            "W1 paste",
            "utf16=4 emoji=true",
            "scroll=96",
        ):
            require(guest.count(token) >= 20, token)
    elif case == "faults":
        for k in ("host", "renderer", "page"):
            rows = re.findall(rf"FAULT \d+ {k} ([0-9.]+)", log)
            require(
                len(rows) == guest.count("W1 inject " + k) == 5
                and max(map(float, rows)) < 1,
                k,
            )
        require(guest.count("reason=ui-timeout") == 5, "page watchdog")
    elif case == "audit":
        for uid in (61008, 61009):
            require(
                f"W1 isolation uid={uid} directory origin cache cookie device PASS"
                in guest,
                uid,
            )
    for line in log.splitlines():
        if line.startswith(
            ("cold ", "CYCLE ", "EDIT ", "FREEZE ", "FAULT ", "W1 isolation ", "PASS ")
        ):
            print(line)
    print("empty groups", ends)


if __name__ == "__main__":
    require(
        len(sys.argv) == 6, "supply cycles editing freeze faults audit directory names"
    )
    for folder, case in zip(
        sys.argv[1:], ["cycles", "editing", "freeze", "faults", "audit"]
    ):
        check(folder, case)
    print("03-01 PASS")
