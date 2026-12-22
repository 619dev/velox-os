"""Check recovery order and classify Chromium diagnostics without exporting raw logs."""
import csv
from pathlib import Path
import re
import sys

STEPS = [
    "M68 sealed generations 1 and 2",
    "M68 rejected generation 1",
    "M68 SIGKILL volume",
    "M68 SIGKILL synced",
    "M68 SIGKILL renamed",
    "M68 SIGKILL committed",
    "M68 rejected consumed generation 2",
    "M68 persisted pins, signed B, GPT and boot files verified",
    "M68 external DTB boot, Notes, JPEG, shutdown and fsck OK",
    "M68 PASS",
]
CATEGORIES = {
    "system_socket": "Failed to connect to socket /run/dbus/system_bus_socket:",
    "address_parse": "Could not parse server address:",
    "name_owner": "org.freedesktop.DBus.NameHasOwner:",
    "power_properties": "object_path= /org/freedesktop/UPower/devices/DisplayDevice:",
}


def require(condition, text):
    if not condition:
        raise ValueError(text)


def classify(trace):
    counts = dict.fromkeys([*CATEGORIES, "other"], 0)
    for line in trace.splitlines():
        if "ERROR:dbus/" in line:
            kind = next((k for k, needle in CATEGORIES.items() if needle in line), "other")
            counts[kind] += 1
    return list(counts.values())


def ordered(log, sequence):
    pos = 0
    for item in sequence:
        pos = log.index(item, pos) + len(item)


def check(folder):
    lines = (folder / "boot.log").read_text(errors="replace").splitlines()
    require([s for s in lines if s.startswith("M68 ")] == STEPS and lines[-1] == STEPS[-1],
            "incomplete fault sequence")
    trace = (folder / "1/serial.log").read_text(errors="replace")
    config = (folder / "boot.conf").read_text()
    ordered(config, ["DEFAULT velox-B", "FDT /board.dtb", "APPEND ", "root=PARTUUID=",
                     "velox.checkpoint="])
    ordered(trace, ["Kernel command line: " + config.split("APPEND ")[1].strip() + "\n",
                    "EXT4-fs (vda2): mounted filesystem", "V4 ready volume=",
                    "M65 B schema=2 notes=10 jpeg=10", "M67 checkpoint verified",
                    'V4 verified installed id="org.example.notes"', "W2 handshake",
                    "V5 storage.get OK", "V5 files.read OK", "reboot: Power down"])
    ordered((folder / "1/host.log").read_text(),
            ["desktop page=Home", "V4 application frame", "V5 storage.get OK",
             "V5 files.read OK", "W1 present home"])
    guest = re.findall(r"M68 guest system socket ([01])", trace)
    browser = re.findall(r"M68 chromium socket ([01]) session address ([01])", trace)
    require(len(guest) == len(browser) == 1, "missing bus observations")
    return STEPS + [f"guest socket={guest[0]}, chromium socket={browser[0][0]}, "
                    f"session address={browser[0][1]}"]


def compare(previous, current):
    check(current)
    yield ["boot", *CATEGORIES, "other"]
    for name, path in [("M7-trial", previous / "1"), ("M7-recovered", previous / "2"),
                       ("M8-recovered", current / "1")]:
        log = (path / "serial.log").read_text(errors="replace")
        ordered(log, ["W2 handshake", "V5 storage.get OK", "V5 files.read OK", "reboot: Power down"])
        yield [name, *classify(log)]


if __name__ == "__main__":
    if len(sys.argv) == 2:
        print("\n".join(check(Path(sys.argv[1]))))
    elif len(sys.argv) == 3:
        csv.writer(sys.stdout, lineterminator="\n").writerows(compare(*map(Path, sys.argv[1:])))
    else:
        raise SystemExit("expected [M7 run] M8 run")
