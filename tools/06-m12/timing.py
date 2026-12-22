"""Run one ordinary 0.5 boot and preserve the systemd start and notification timeline."""
from pathlib import Path
import time
from accept import guest
import migrate as m
from migration import fsck

if not __debug__ or Path.cwd() != Path("/work"):
    raise RuntimeError("disposable builder only")
disk = Path("data.raw")
m.copy_checked(m.SOURCE, disk, m.checksum(m.SOURCE))
args = ("console=ttyAMA0 root=/dev/vda rootfstype=ext4 ro rootwait "
        "systemd.mask=serial-getty@ttyAMA0.service systemd.log_target=kmsg "
        "systemd.unit=multi-user.target")
start = time.time()
trace = guest(1, "/a/root.raw", args, "deny", Path("/tools/05-m7/legacy_ui.py"))
end = time.time()
assert b"V4 open UNTRUSTED_SIGNER" in trace
assert not any(x in trace for x in (b"V4 application frame", b"W2 handshake",
                                    b"V5 storage.get OK", b"V5 files.read OK"))
fsck(disk)
assert m.export(disk) == m.export(m.SOURCE)
print("M612 denied, data and fsck OK", start, end)
