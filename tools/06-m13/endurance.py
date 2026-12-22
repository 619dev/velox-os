"""One uninterrupted two-hour series of forced guest stops on a single data copy."""
import csv
from pathlib import Path
import re
import time
from accept import guest
import migrate as m
from migration import fsck

if not __debug__ or Path.cwd() != Path("/work"):
    raise RuntimeError("disposable builder only")
disk = Path("data.raw")
source = m.checksum(m.SOURCE)
m.copy_checked(m.SOURCE, disk, source)
expected = m.export(disk)
args = ("console=ttyAMA0 root=/dev/vda rootfstype=ext4 ro rootwait "
        "systemd.mask=serial-getty@ttyAMA0.service systemd.log_target=kmsg "
        "systemd.unit=multi-user.target")
with Path("/proof/boots.csv").open("x", buffering=1) as stream:
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow("boot start_s end_s cut replay denied services timeouts".split())
    start = time.monotonic()
    n = 0
    while True:
        before = time.monotonic() - start
        cut = before < 7200
        n += 1
        data = guest(n, "standard.raw", args, "deny-cut" if cut else "deny",
                     Path("/tools/05-m7/legacy_ui.py"))
        end = time.monotonic() - start
        text = re.sub(r"\x1b\[[0-9;]*m", "", data.decode(errors="replace"))
        assert "V4 open UNTRUSTED_SIGNER" in text
        assert not any(x in text for x in ("V4 application frame", "W2 handshake",
                                           "V5 storage.get OK", "V5 files.read OK"))
        replay = "EXT4-fs (vdb): recovery complete" in text
        assert replay == (n > 1)
        services = sum(f"Started velox-{key}.service" in text for key in
                       ("device@battery", "device@sensor", "resource@audio",
                        "resource@camera", "resource@network"))
        failures = text.count("start operation timed out")
        writer.writerow([n, f"{before:.3f}", f"{end:.3f}", int(cut), int(replay), 1, services, failures])
        if not cut:
            break
fsck(disk)
assert m.export(disk) == expected and m.checksum(m.SOURCE) == source
print("M613 clean shutdown, fsck, ten records and source digest OK")
