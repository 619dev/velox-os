"""Cold-boot the standard root, a test-key copy and then the unchanged standard root."""
from pathlib import Path
from accept import guest
import migrate as m
from migration import fsck

if not __debug__ or Path.cwd() != Path("/work"):
    raise RuntimeError("disposable builder only")
disk = Path("data.raw")
m.copy_checked(m.SOURCE, disk, m.checksum(m.SOURCE))
expected = m.export(disk)
args = ("console=ttyAMA0 root=/dev/vda rootfstype=ext4 ro rootwait "
        "systemd.mask=serial-getty@ttyAMA0.service systemd.log_target=console "
        "systemd.unit=multi-user.target")
for n, policy in enumerate(("standard", "trusted", "standard"), 1):
    allowed = policy == "trusted"
    trace = guest(n, policy + ".raw", args, policy,
                  Path("/tools/06-m11/home.py" if allowed else "/tools/05-m7/legacy_ui.py"))
    assert (b"V4 open UNTRUSTED_SIGNER" in trace) != allowed
    for token in (b"V4 application frame", b"W2 handshake", b"V5 storage.get OK",
                  b"V5 files.read OK", b"M610 private DisplayDevice GetAll absent",
                  b"W1 browser closed cleanly"):
        assert (token in trace) == allowed, token
    for token in (b"ERROR:dbus/", b"Failed to initialize cpuinfo", b"devtools_pipe_handler",
                  b"W1 engine failure", b"N6 test "):
        assert token not in trace, token
    fsck(disk)
    assert m.export(disk) == expected
    print("M611", n, policy, "read and closed" if allowed else "signer denied", "fsck and data OK")
