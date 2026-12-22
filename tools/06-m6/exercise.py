"""Linux process-loss tests against an offline synthetic ext4 volume."""
import os
from pathlib import Path
import signal

import migrate as m
from delta import capture, restore
from migration import fsck, inject, migrate


def exercise():
    base = Path("backup.raw")
    disk = Path("data.raw")
    patch = Path("checkpoint.delta")
    trusted = m.checksum(m.SOURCE)
    m.copy_checked(m.SOURCE, base, trusted)
    fsck(base)
    expected = m.encode(m.export(base))
    for point in ("copy", "partial-v2", "synced", "published"):
        m.copy_checked(base, disk, trusted)

        def fault(stage, *args):
            if stage == point:
                if stage == "partial-v2":
                    tmp, content = args
                    inject(tmp, m.V2, content[:len(content)//2])
                os.kill(os.getpid(), signal.SIGKILL)

        pid = os.fork()
        if not pid:
            migrate(base, trusted, disk, fault)
            os._exit(1)
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == -signal.SIGKILL
        before = m.checksum(disk)
        if point != "published":
            assert before == trusted
        migrate(base, trusted, disk)
        assert point != "published" or before == m.checksum(disk)
        assert m.raw(disk, m.V2) == expected and m.export(disk) == m.export(base)
        assert not disk.with_suffix(".migrating").exists()
        print(point, "SIGKILL restart OK, 10 notes and JPEG references intact")

    extra = b"post-migration synthetic write\n"
    inject(disk, "/checkpoint.txt", extra)
    fsck(disk)
    digest = m.checksum(disk)
    migrate(base, trusted, disk)
    assert m.checksum(disk) == digest
    print("migration retry preserved later file")
    pin = capture(base, disk, patch)
    assert patch.stat().st_size < base.stat().st_size
    with disk.open("r+b") as f:
        f.truncate(4096)
    restore(base, patch, pin, disk)
    fsck(disk)
    assert m.checksum(disk) == digest and m.raw(disk, "/checkpoint.txt") == extra
    assert m.raw(disk, m.V2) == expected and m.export(disk) == m.export(base)
    assert m.checksum(m.SOURCE) == m.checksum(base) == trusted
    print("checkpoint bytes", patch.stat().st_size, "base bytes", base.stat().st_size)
    print("4 KiB truncated volume restored byte-for-byte including post-migration file")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    exercise()
