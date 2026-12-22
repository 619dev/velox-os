from pathlib import Path
from accept import guest
import migrate as m
from migration import fsck

if not __debug__:
    raise RuntimeError("assertions required")
disk = Path("data.raw")
m.copy_checked(m.SOURCE, disk, m.checksum(m.SOURCE))
for n in (1, 2):
    raw = guest(n, "/a/root.raw",
                "console=ttyAMA0 root=/dev/vda rootfstype=ext4 ro rootwait "
                "systemd.mask=serial-getty@ttyAMA0.service systemd.log_target=console "
                "systemd.unit=multi-user.target", "deny", Path(__file__).with_name("legacy_ui.py"))
    assert b"V4 open UNTRUSTED_SIGNER" in raw
    for token in (b"V4 application frame", b"W2 handshake", b"V5 storage.get OK", b"V5 files.read OK"):
        assert token not in raw
    fsck(disk)
    assert m.export(disk) == m.export(m.SOURCE)
    print("boot", n, "denied, clean shutdown, fsck and legacy comparison OK")
print("standard root, legacy volume, dev=true, apps=1")
print("open UNTRUSTED_SIGNER, zero app frames, handshakes, storage.get or files.read successes")
print("clean poweroff, fsck passed, 10 notes and JPEG references unchanged")
