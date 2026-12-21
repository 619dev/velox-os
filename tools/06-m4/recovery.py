"""Verify the lab backup against the powered-off fixture, then rehearse recovery."""
from pathlib import Path
import shutil
import sys
import tempfile

from migrate import checksum, copy_checked, require


def recover(root, source):
    backup = root / "backup.raw"
    expected = checksum(source)
    require(backup.stat().st_size == 256 * 1024**2 and checksum(backup) == expected, "backup")
    with tempfile.TemporaryDirectory(dir=root) as folder:
        scratch = Path(folder)
        disk = scratch / "target.raw"
        shutil.copyfile(root / "candidate.raw", disk)
        with disk.open("r+b") as out:
            out.truncate(4096)
        prior = checksum(disk)
        for fault in ("truncated", "modified"):
            broken = scratch / (fault + ".raw")
            if fault == "truncated":
                with backup.open("rb") as f:
                    broken.write_bytes(f.read(4096))
            else:
                shutil.copyfile(backup, broken)
                with broken.open("r+b") as out:
                    first = out.read(1)[0]
                    out.seek(0)
                    out.write(bytes([first ^ 1]))
            try:
                copy_checked(broken, disk, expected)
            except ValueError as e:
                require(str(e) == "disk digest mismatch", "unexpected error")
            else:
                raise ValueError("accepted damaged backup")
            require(checksum(disk) == prior, "failed restore changed target")
            print(f"{fault} backup rejected, prior target preserved")
        copy_checked(backup, disk, expected)
        require(checksum(disk) == expected == checksum(root / "restore.raw"), "recovery mismatch")
    print("full restore matches original and guest restore input", backup.stat().st_size)


if __name__ == "__main__":
    recover(Path(sys.argv[1]), Path(sys.argv[2]))
