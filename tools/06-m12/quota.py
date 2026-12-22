"""A bounded boot-only CPU quota comparison, all disk changes disposable."""
from pathlib import Path
from accept import guest
import migrate as m

if not __debug__ or Path.cwd() != Path("/work"):
    raise RuntimeError("disposable builder only")
m.copy_checked(m.SOURCE, Path("data.raw"), m.checksum(m.SOURCE))
args = ("console=ttyAMA0 root=/dev/vda rootfstype=ext4 ro rootwait "
        "systemd.mask=serial-getty@ttyAMA0.service systemd.log_target=kmsg "
        "systemd.unit=multi-user.target")
guest(1, "standard.raw", args, "observe-cut", Path("/tools/06-m12/watch.py"))
print("M612 boot observation finished")
