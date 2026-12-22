"""Switch the root trust policy across cold boots with the same legacy data copy."""
import os
from pathlib import Path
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
        "systemd.mask=serial-getty@ttyAMA0.service systemd.log_target=console "
        "systemd.unit=multi-user.target")
cut = os.environ.get("POLICY_MODE") == "cut"
for n, policy in enumerate(("trusted", "standard", "trusted"), 1):
    allowed = policy == "trusted"
    trace = guest(n, "trusted.raw" if allowed else "/a/root.raw", args, "deny-cut" if cut and n == 2 else policy,
                  Path("/tools/06-m5/ui.py" if allowed else "/tools/05-m7/legacy_ui.py"))
    assert (b"V4 open UNTRUSTED_SIGNER" in trace) != allowed
    for token in (b"V4 application frame", b'V4 verified installed id="org.example.notes"',
                  b"W2 handshake", b"V5 storage.get OK", b"V5 files.read OK"):
        assert (token in trace) == allowed, token
    assert (b"EXT4-fs (vdb): recovery complete" in trace) == (cut and n == 3)
    if cut and n == 2:
        print("P05 2 standard UNTRUSTED_SIGNER, no read, forced stop")
        continue
    if cut and n == 3:
        print("P05 3 journal replay complete")
    fsck(disk)
    assert m.export(disk) == expected
    print("P05", n, policy, "note and JPEG read" if allowed else "UNTRUSTED_SIGNER, no read",
          "clean shutdown, fsck and 10 records verified")
assert m.checksum(m.SOURCE) == source
