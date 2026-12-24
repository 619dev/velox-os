"""Validate a QEMU run without privilege or extraction."""
import gzip
import hashlib
import json
from pathlib import Path
import stat
import sys

EXPECTED = dict(callbacks="acm roundtrip ok", positive="acm roundtrip ok", invalid="reject request", silent="reject timeout",
                badack="reject ack", disk="reject storage", alone="reject no-acm", gki="reject no-acm")


def require(test, reason):
    if not test:
        raise ValueError(reason)


def audit(raw):
    pos = 0
    for name, mode, device in (("dev", stat.S_IFDIR | 0o755, (0, 0)),
                               ("sys", stat.S_IFDIR | 0o755, (0, 0)),
                               ("dev/console", stat.S_IFCHR | 0o600, (5, 1)),
                               ("init", stat.S_IFREG | 0o500, (0, 0)),
                               ("TRAILER!!!", 0, (0, 0))):
        require(raw[pos:pos+6] == b"070701", "newc magic")
        fields = [int(raw[i:i+8], 16) for i in range(pos+6, pos+110, 8)]
        require(fields[1:6] == [mode, 0, 0, 1, 0] and tuple(fields[9:11]) == device, name)
        pos += 110
        require(raw[pos:pos+fields[11]] == name.encode() + b"\0", "unexpected member")
        pos = (pos + fields[11] + 3) & ~3
        size = fields[6]
        if name == "init":
            elf = raw[pos:pos+size]
            require(len(elf) == size and elf[:6] == b"\x7fELF\x02\x01" and elf[18:20] == b"\xb7\0",
                    "expected ARM64")
            off = int.from_bytes(elf[32:40], "little")
            count = int.from_bytes(elf[56:58], "little")
            require(count and off + 56 * count <= len(elf) and elf[54:56] == b"8\0", "program headers")
            types = {int.from_bytes(elf[i:i+4], "little") for i in range(off, off+56*count, 56)}
            require(1 in types and not types & {2, 3}, "expected static executable")
        else:
            require(not size, "unexpected member content")
        pos = (pos + size + 3) & ~3
    require(not any(raw[pos:]), "trailing archive")
    return hashlib.sha256(elf).hexdigest()


def validate(mode, log):
    kernel = "6.1.174-gf870a38a2536" if mode == "gki" else "6.12.122+deb13-arm64"
    require("Linux version " + kernel + " " in log and "Machine model: linux,dummy-virt" in log, mode)
    require("Run /init as init process" in log and "Kernel panic" not in log and
            "Oops:" not in log and "BUG:" not in log, mode)
    result = "VELOX07 " + EXPECTED[mode]
    require([s for s in log.splitlines() if s.startswith("VELOX07 ")] == [result], mode + " result")
    require(log.count("reboot: Power down") == 1 and log.index(result) < log.index("reboot: Power down"),
            mode + " shutdown")
    host = [s for s in log.splitlines() if s.startswith("HOST ")]
    require(host == (["HOST ttyACM0 verified 6af8b231"] if mode in ("positive", "badack", "callbacks") else []),
            mode + " host response")
    marker = "CALLBACK blocked=3 unknown=1 cancelled=1 ram=unchanged"
    require([s for s in log.splitlines() if s.startswith("CALLBACK ")] ==
            ([marker] if mode == "callbacks" else []), mode + " callback evidence")
    if mode == "callbacks":
        require(log.index("ttyACM0: USB ACM device") < log.index(marker) < log.index(host[0]) <
                log.index(result), "unexpected callback timing")
    for event in ("using dummy_hcd", "ttyACM0: USB ACM device"):
        require((event in log) == (mode not in ("alone", "gki")), mode + " USB")
    require(("[vda] 16384 512-byte logical blocks" in log) == (mode == "disk"), mode + " disk")


def verify(folder):
    packed = (folder / "waffle-ram.cpio.gz").read_bytes()
    init = audit(gzip.decompress(packed))
    for mode in EXPECTED:
        validate(mode, (folder / (mode + ".log")).read_text())
    canary = hashlib.sha256(bytes(range(256))*32768).hexdigest()
    require((folder / "canary.sha256").read_text().strip() == canary, "canary changed")
    return dict(init_sha256=init, archive_sha256=hashlib.sha256(packed).hexdigest(), bytes=len(packed),
                canary_sha256=canary, cases=EXPECTED, usb="QEMU dummy_hcd, g_serial, cdc_acm",
                callback_model="five isolated userspace workers", vendor_callbacks_executed=False,
                physical_usb_verified=False, physical_storage_verified=False, temporary_boot_verified=False)


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1])), indent=2, sort_keys=True))
